# Runewarp

Runewarp publishes local Services to Visitors and connects Endpoints privately over shared Tunnels. This glossary defines the canonical language for roles, routing, transport, trust, and lifecycle across Runewarp Core.

## Roles and components

**Core**:
The open-source Runewarp implementation, distinct from any compatible **Control**.
_Avoid_: control plane, managed service

**Relay**:
The Runewarp component that routes **Visitor** TLS by **Public hostname** and pairs **Tunnel connections** for private **Endpoint links** by identity. It terminates the Tunnel connections while the application traffic stays encrypted.
_Avoid_: Server, edge proxy, gateway, node

**Relay instance**:
One running process of the **Relay** component. Multiple Relay instances may temporarily overlap behind one **Relay address** during replacement.
_Avoid_: Relay, Relay node, worker, replica

**Endpoint**:
The Runewarp component that authenticates with an **Endpoint identity** and forwards traffic between **Relay instances** and **Local backends**, and between itself and its **Peers**.
_Avoid_: Client, agent, connector, node

**Endpoint instance**:
One running process of the **Endpoint** component.
_Avoid_: Endpoint, connection, replica

**Visitor**:
An outside party, unauthenticated at **Relay** ingress, that connects to a routed **Public hostname**, whether directly or through a local tool or wrapper. A **Local backend** may still authenticate it.
_Avoid_: Endpoint, user agent

**Local backend**:
The operator-run local TCP or UDP target that an **Endpoint instance** connects to after selecting a **Service**. It terminates TLS under **TLS passthrough** and receives plaintext in **Terminate mode**.
_Avoid_: Service, tunnel

**Control**:
The external coordinator that supplies **Managed mode** inputs and authenticates **Relays** and **Endpoints** over HTTPS.
_Avoid_: Control plane when referring to the runtime, Relay address

## Routing and hostnames

**Tunnel**:
A configured routing and trust unit on a **Relay**: the **Endpoint identities** that may host for it, the **Public hostnames** it routes for **Visitors**, the callers it accepts **Endpoint links** from, or both audiences.
_Avoid_: Connection, session

**Tunnel ID**:
The **Control**-owned opaque identifier for one **Tunnel** in **Managed mode**, unique within an **Authorization snapshot** and used as the continuity key for that Tunnel's live **Tunnel pool**. **Static mode** has no Tunnel ID.
_Avoid_: tunnel UUID, ordinal, tunnel index

**Tunnel pool**:
The joined **Tunnel connections** hosting for one **Tunnel** on one **Relay instance**. Each member can host Visitors, links or both. A withdrawn member can remain in the pool until close. A caller-only connection never joins the pool.
_Avoid_: Tunnel, cluster, active Endpoint pool

**Visitor listener**:
A **Relay instance** TCP listener that accepts **Visitor** TLS and **Relay ACME** challenges for the **Relay hostname**. **Visitor PROXY v2 ingress** is an optional mode of it.
_Avoid_: Tunnel listener, public listener, ingress proxy

**Tunnel listener**:
A **Relay instance** UDP listener that accepts **Endpoint instance** **Tunnel connections**.
_Avoid_: Visitor listener

**Public hostname**:
An operator-owned, fully qualified application hostname (at least two labels, so never `localhost`) that a **Relay** routes through a **Tunnel**.
_Avoid_: Relay hostname, tunnel hostname

**Relay hostname**:
The DNS hostname that identifies a **Relay** itself, never an operator application.
_Avoid_: Public hostname, app hostname, Relay address

**Relay address**:
The **Relay hostname** with an optional port that an **Endpoint instance** dials for its **Tunnel connection**. Never an IP literal. Unlike a **Public hostname**, it may be a single label such as `localhost`.
_Avoid_: Relay hostname, bind address

**Control address**:
The DNS hostname with an optional port that identifies **Control**. HTTPS is mandatory and inferred.
_Avoid_: Relay address, URL

**Public hostname authorization**:
The Relay-owned rule that allows a **Tunnel** to admit traffic only for the **Public hostnames** its operator granted, each exact or a **Wildcard Public hostname**. An exact grant always wins over a wildcard, even on another Tunnel, and every hostname still routes through exactly one Tunnel. The **Relay hostname** never routes.
_Avoid_: Endpoint registration, suffix routing

**Visitor networks**:
The optional per-**Tunnel** allowlist of source IP networks that restricts which **Visitors** may reach that Tunnel's **Public hostnames**. Leaving it unset allows every source; an empty list refuses every Visitor. It is layer 4 network scoping, not Visitor authentication.
_Avoid_: IP filter, firewall rule, Visitor authentication, trusted networks

**Wildcard Public hostname**:
A configured `*.parent.domain` grant that covers exactly one leftmost label under a parent of at least two labels, never the parent itself or deeper names. It is an explicit operator grant, so it covers every matching name, including names with no DNS record.
_Avoid_: Catch-all, suffix match, multi-label wildcard

**Authorization snapshot**:
The immutable set of Public hostname, hosting and caller grants the Relay uses for handshake admission, routing and revocation.
_Avoid_: Tunnel registry, handshake config, routing table

**Relay-authoritative routing**:
The routing model where the **Relay** chooses the **Tunnel** from **Public hostname authorization**, and the **Endpoint** only performs **Service hostname matching** after that selection.
_Avoid_: Endpoint registration, Endpoint-authoritative routing

**Service**:
An Endpoint-side routing unit, one `[[service]]` block or `--service` item, identified by a unique **Service name**, that maps incoming admitted traffic to a **Local backend** through its **Service target**. **Visitors** select it by **Public hostname** and **Peers** by **Service name**.
_Avoid_: Backend, process, app

**Service target**:
The URL that names a **Service**'s **Local backend** and the transport used to reach it: `tcp://HOST:PORT`, or `udp://HOST:PORT` for a Service **Peers** use. It names the transport only; the **TLS mode** is chosen separately.
_Avoid_: Backend address, tls://, Forward target

**Hostname assignment**:
A **Public hostname** or **Wildcard Public hostname** that **Control** associates with one **Service name** and certificate source on a particular **Endpoint**. The **Service target** and consent stay local.

**Assignment-only routing**:
A **Managed** Endpoint policy that admits **Visitors** only through a **Hostname assignment** to an opted-in **Service** with the assigned certificate source available. Local hostname rules and the **Catch-all Service** never apply, even with no assignments.

**Managed hostname opt-in**:
The operator's permission for a named **Service** on a **Managed** Endpoint to receive assigned **Public hostnames** and appear by name in the hosting session's **Managed state document** (`services.names`). It grants neither **Public hostname authorization** nor **Peer** access, and never exposes backends, paths, keys, or policies.

**Service hostname matching**:
The Endpoint-side rule that selects a **Service** from its configured **Public hostnames**, exact before **Wildcard Public hostname**, then the **Catch-all Service** if one is configured, after traffic has already been admitted into a **Tunnel**.
_Avoid_: Public hostname authorization, Endpoint registration

**Catch-all Service**:
The one **Service** in an Endpoint configuration whose hostnames are written as `"*"` alone instead of explicit **Public hostnames**; it still requires its own unique **Service name**, and an Endpoint has at most one, alongside any number of other named Services. Under local routing it receives every hostname admitted into its **Tunnel** that no other Service matches, and it always uses **TLS passthrough**, because terminating TLS needs known hostnames.
_Avoid_: Default service, wildcard service

**Services snapshot**:
The immutable Endpoint-instance set of **Services** and their **Terminate mode** TLS configs, shared by every **Tunnel connection** and replaced whole by a config reload. Each **Visitor** stream routes against the snapshot it started with.
_Avoid_: Service registry, routing table

**Hostname mirroring**:
The operator practice of repeating explicit **Public hostnames** in Relay **Tunnels** and Endpoint **Services** so both sides route the same traffic independently, even when their groupings differ.
_Avoid_: Duplicate hostname config, registration

## Tunnel transport and traffic

**Tunnel connection**:
A live authenticated session opened by one **Endpoint instance** to one **Relay instance**. Once joined it may host for its key's **Tunnel**, carry the **Endpoint links** its own Endpoint calls, or both.
_Avoid_: Tunnel, route

**Tunnel control stream**:
The first stream the **Endpoint instance** opens inside a **Tunnel connection**'s WebTransport session. It carries generation snapshots, replacement hints, joins, changes to hosting grants, link setup and retirement, placement withdrawal and drain. The connection lives and dies with this stream. Configuration travels separately.
_Avoid_: Tunnel event stream, event subscription, association SSE, Managed session

**Relay runtime generation**:
An opaque identifier minted at every start of one **Relay instance** to distinguish one running incarnation from another behind the same **Relay address**. It is not a credential, certificate, or enrollment identity.
_Avoid_: Relay version, instance ID, Blue/Green

**Replacement hint**:
An optional **Relay runtime generation** that a **Relay instance** advertises on its **Tunnel control stream** to name another **Relay instance** behind the same **Relay address**. It carries no address, credential, or configuration.
_Avoid_: redirect, migration target, failover address

**Candidate Tunnel connection**:
A second **Tunnel connection** an **Endpoint instance** opens to the same **Relay address** while a **Replacement hint** stands, joining as a second active connection only after reaching the hinted **Relay runtime generation**. Streams never move to it, and it never counts for **Endpoint assignment convergence** or **Endpoint readiness**.
_Avoid_: standby connection, failover connection, migration

**Visitor stream**:
The bidirectional stream carrying exactly one **Visitor** through one **Tunnel connection**. Its two directions can finish independently.
_Avoid_: Receive slot, application stream, reverse stream, proxy

**Visitor credit**:
An **Endpoint**-offered opportunity for a **Relay instance** to open a **Visitor stream**, backed by reserved Endpoint-instance handler capacity. Idle credit is unassigned capacity; an active Visitor retains its capacity until its stream ends.
_Avoid_: Receive slot, backend capacity, request slot

**TLS passthrough**:
The Visitor-traffic behavior where Runewarp forwards customer TLS without decrypting it on the public **Relay**. The Relay always uses TLS passthrough for routed traffic, and a **Service** in this **TLS mode**, the default, preserves it to the **Local backend**.
_Avoid_: Raw proxy mode

**Terminate mode**:
The per-**Service** **TLS mode**, chosen with `visitor-tls = "terminate"`, where the **Endpoint instance** terminates **Visitor** TLS itself and forwards plaintext TCP to the **Local backend**.
_Avoid_: Edge termination, decrypted mode

**TLS mode**:
The per-**Service** choice between **TLS passthrough** (the default) and **Terminate mode** on the **Endpoint**, made with `visitor-tls`, independent of the **Service target**.
_Avoid_: Relay mode, tunnel mode

**Canonical Visitor TCP tuple**:
The normalized **Visitor** source and original destination IP addresses and ports carried on every **Visitor stream**, derived either from the accepted socket or from **Visitor PROXY v2 ingress**.
_Avoid_: accepted peer, forwarded headers, raw PROXY header

**Visitor PROXY v2 ingress**:
The optional strict **Visitor listener** mode that requires trusted peers to supply a valid PROXY protocol v2 TCP tuple on every **Visitor** connection. It is independent from **Backend PROXY v2 emission**.
_Avoid_: Visitor proxy, automatic PROXY detection, mixed ingress

**Backend PROXY v2 emission**:
The per-**Service** option that writes a freshly encoded PROXY protocol v2 header containing the **Canonical Visitor TCP tuple** to that **Local backend**. It is independent from **Visitor PROXY v2 ingress**.
_Avoid_: forwarding the ingress header, global backend emission

**Join**:
The exchange after a **Tunnel connection**'s first snapshot where the **Endpoint instance** offers what it can host and the **Relay instance** acknowledges the part current grants allow. The Relay reserves capacity during admission. Placement and Managed coverage start only after the join.
_Avoid_: registration, handshake

**Availability**:
The hosted work one joined **Tunnel connection** can receive: **Visitor streams**, **Endpoint links** from **Peers**, both or neither. It narrows with grants and never widens without a fresh **Join**.
_Avoid_: credit, readiness, role flags

## Peers and Forwards

**Peer**:
An **Endpoint** authenticated by its exact **Endpoint identity** to another Endpoint through an **Endpoint link**. Calling and hosting are separate permissions, and neither direction grants the other.
_Avoid_: client, node, Visitor

**Endpoint link**:
An authenticated, encrypted connection one **Endpoint instance** opens to one exact **Endpoint identity** through one **Relay instance**, which forwards its packets without reading them. It carries **Flows** to any **Service** of that identity that admits the caller.
_Avoid_: tunnel, peer connection, Tunnel connection

**Flow**:
One TCP connection or one UDP conversation carried to a named **Service** over an **Endpoint link**. Only the caller opens flows, and a flow never moves to another link.
_Avoid_: stream, session, Visitor stream

**Service name**:
The local identifier of a **Service**, unique within its **Endpoint**, required on every Service including the **Catch-all Service** regardless of whether it serves **Visitors**, **Peers**, or both. **Peers** also use it to select a Service.
_Avoid_: Public hostname, alias

**Forward**:
A local listener, one `[[forward]]` block or `--forward` item, whose TCP connections and UDP conversations become **Flows** to one **Forward target**.
_Avoid_: port forward, tunnel, Service

**Forward target**:
A **Peer** and one of its **Service names**, written `PEER/SERVICE`. The Peer part is a **Peer name** or an **Identity fingerprint**.
_Avoid_: Service target, backend

**Peer name**:
A local single-label shorthand for one **Endpoint identity**, from `[peers]` or, for one-shot `runewarp connect` calls only, from **Control**'s per-caller directory. Local `[peers]` pins stay ahead of Control's directory. Persistent **Forwards** and inbound `allow-peers` resolve only local `[peers]` pins and exact **Identity fingerprints**.
_Avoid_: alias when writing docs, hostname, Endpoint ID

**Binding**:
The **Endpoint identity** a **Peer name** selects at one moment. Changing it is a rebind, which retires old **Endpoint links** before new **Flows** use the new key.
_Avoid_: DNS record, registration

**Caller grant**:
An explicit **Endpoint identity** in a **Tunnel**'s `allow-peers`, which lets that caller open **Endpoint links** to the Tunnel's hosts. A **Service**'s own `allow-peers` decides independently which callers reach that Service.
_Avoid_: Peer policy when meaning the Relay side, ACL

## Identities, certificates, and trust

**Endpoint identity**:
The durable pinned public-key identity used by one or more **Endpoint instances** to authenticate to **Relay instances** and **Control**: the SHA-256 fingerprint derived from the SubjectPublicKeyInfo of a stored ECDSA P-256 private key. It is stored as one key file; key rotation changes it.
_Avoid_: Client identity, certificate, serial number

**Identity fingerprint**:
The text form of an **Endpoint identity** or **Relay identity**: `rw1` followed by 58 lowercase Bech32m characters, which carry the SPKI SHA-256 and a checksum. It names a key, not a logical Relay or Endpoint, and grants nothing by itself.
_Avoid_: `rwid_` value, bare hex, key ID, Relay ID, Endpoint ID

**Endpoint identity certificate**:
The self-signed certificate an **Endpoint instance** builds in memory from its key on each connection attempt to carry its **Endpoint identity**. It is never stored and has no meaning beyond the public key.
_Avoid_: Endpoint identity, Relay certificate

**Relay identity**:
The durable pinned public-key identity a **Relay** presents to **Control**, distinct from the **Relay certificate** used on the **Tunnel listener**. It is stored as one key file; process restart preserves it and key rotation changes it.
_Avoid_: Relay certificate, Relay hostname, serial number

**Relay identity certificate**:
The self-signed certificate a **Relay instance** builds in memory from its key to present its **Relay identity** to **Control**. It is never stored and has no meaning beyond the public key.
_Avoid_: Relay certificate, Relay identity

**Relay certificate**:
The certificate a **Relay instance** presents for the **Relay hostname** on the **Tunnel listener**. It comes from **Relay ACME**, from `runewarp relay cert` (self-signed, no expiry), or from operator-supplied files. It is unrelated to the **Relay identity**.
_Avoid_: Service certificate, Relay identity, Relay CA

**Exclusive CA trust**:
The trust model where a peer validates a remote certificate only against a configured CA bundle instead of the system trust store.
_Avoid_: System trust, mixed trust

**Control trust**:
The process-wide TLS trust policy (system roots by default, or **Exclusive CA trust** when `ca-file` or `--ca-file` is set) applied when a **Relay** or **Endpoint** dials **Control**; on an **Endpoint**, the same policy governs connections to **Relays**.
_Avoid_: separate Relay trust, per-peer trust

**Relay ACME**:
The automatic certificate path where a **Relay instance** provisions and renews the **Relay certificate** for the **Relay hostname**.
_Avoid_: Endpoint ACME, Service ACME

**Certificate owner**:
The one cooperating **Relay instance** on a host allowed to drive **Relay ACME** and publish durable Relay certificate state. Ownership lasts until that process exits.
_Avoid_: Renewal lease, rollout leader, account owner

**Relay certificate snapshot**:
An immutable, validated **Relay certificate** and matching private key used for ordinary Tunnel TLS while certificate acquisition or renewal is unavailable. It contains no ACME account or **Authorization snapshot** material and never answers ACME challenges.
_Avoid_: Serving snapshot, ACME state transfer, authorization export, passive ACME manager

**Consumed challenge route**:
An observed **Relay hostname** TLS-ALPN path reaching the intended **Certificate owner**, distinct from desired ingress configuration, Visitor placement, and Tunnel selection.
_Avoid_: Promotion, routing intent, challenge readiness flag

**Certificate maintenance**:
The terminal **Relay instance** condition that stops new admission when certificate safety or finite certificate recovery is exhausted. It never resumes a drained Relay instance.
_Avoid_: Paused rollout, certificate fallback, rollback

**Service certificate**:
The certificate an **Endpoint instance** presents to a **Visitor** for a **Public hostname** when a **Service** uses **Terminate mode**. It comes from **Endpoint ACME** or from the Service's own operator-supplied files.
_Avoid_: Relay certificate, public certificate, Service CA

**Endpoint ACME**:
The automatic certificate path where an **Endpoint instance** provisions and renews **Service certificates** for **Services** in **Terminate mode** that have no certificate files of their own.
_Avoid_: Relay ACME, tunnel ACME

## Managed mode

**Static mode**:
The startup shape in which local configuration supplies Relay authorization and Endpoint **Relay addresses**.
_Avoid_: Managed mode

**Managed mode**:
The startup shape in which **Control** supplies Relay authorization or Endpoint **Relay address** assignments.
_Avoid_: Static mode, self-hosted baseline

**Managed session**:
The authenticated live relationship between one **Relay instance** or **Endpoint instance** and **Control** for receiving versioned snapshots and sending **Managed state documents**. It is separate from **Relay readiness**, Visitor traffic, and **Tunnel connections**.
_Avoid_: Tunnel connection, data path, control channel

**Managed session incarnation**:
The **Control**-issued identity of one admitted **Managed session**, distinct from a **Relay runtime generation** and authentication credentials. Reconnecting creates a different incarnation even while the same process keeps serving.
_Avoid_: Process generation, authorization token, WebTransport session ID

**Revision**:
The **Control**-owned opaque identifier for immutable complete **Managed mode** role content (excluding Relay publication-ordering metadata such as `change_seq`). **Core** compares revisions for equality only and reports the last applied Revision in every **Managed state document**.
_Avoid_: version number, sequence number, generation

**Managed state document**:
The complete current state a Managed **Relay instance** or **Endpoint instance** sends to **Control**, carrying its applied **Revision** and current role facts with no deltas. Managed **Relay instances** also carry `completed_change_seq` for **Withdrawal completion** when Control supplies `change_seq`. Hosting **Endpoint instances** also include their loaded opted-in **Service** inventory (`services`, distinct from Relay coverage in `relays`), while **Peer** caller sessions (`runewarp connect`) and **Relays** omit it.
_Avoid_: State document, acknowledgment, heartbeat, status report

**Withdrawal completion**:
The session-bound, ordered evidence a Managed **Relay instance** reports (`completed_change_seq`) only after committing an **Authorization snapshot** and ending both affected public **Visitor** work and private **Endpoint link** forwarding locally. Distinct from **Revision** equality, aggregate counts, **Withdrawal quiescence**, and **Reported quiescence**.
_Avoid_: applied revision, quiescence, lease, peer acknowledgement

**Endpoint assignment convergence**:
The Managed **Endpoint instance** aggregate of whether assigned **Relay addresses** have joined **Tunnel connections**: Unconverged when none are connected, Partially converged when some are connected, and Converged when all are connected or the assignment is empty. **Retiring** addresses are excluded.
_Avoid_: Assignment convergence, Endpoint readiness, readiness, applied revision

**Retiring**:
The Managed **Endpoint instance** lifecycle state for a connected **Relay address** removed from its assignment. Its live **Tunnel connection** stays open until remote Relay closure, process shutdown, or the Endpoint instance closes the oldest Retiring connections to keep its Maintaining and Retiring addresses within a fixed budget, and can be re-adopted if the address returns before then.
_Avoid_: drain, local close, cancelled

**Endpoint readiness**:
The one-shot **Static mode** signal emitted when an **Endpoint instance** joins its first **Tunnel connection** to a configured **Relay address**.
_Avoid_: Endpoint assignment convergence, Relay readiness

**HTTP redirect listener**:
An opt-in plaintext TCP listener on a **Relay instance** that answers each HTTP request locally, redirecting a **Visitor** that arrives for an authorized **Public hostname** to HTTPS. The listener is Relay-wide; each **Tunnel**'s `http-redirect` flag decides whether its Public hostnames redirect or get the same answer as an unknown hostname. It never forwards bytes through a **Tunnel**. Its connections have their own admission pool and metrics and never count toward Visitor admission or Visitor metrics.
_Avoid_: HTTP ingress, plaintext Visitor connection

## Readiness, drain, and shutdown

**Relay readiness**:
The externally observable ingress-admission signal for one **Relay instance**. When it succeeds, new load-balanced **Visitor** traffic may land there; when it fails, new load-balanced traffic should stop landing there.
_Avoid_: Graceful shutdown, tunnel coverage, health

**Placement withdrawal**:
The **Endpoint instance** permanently stops new placement on one **Tunnel connection** during graceful shutdown or Static removal of a **Relay address**. It refuses new **Flows**, closes empty **Endpoint links** and lets admitted Flows and committed **Visitor streams** finish within the deadline. Other connections keep their own grants.
_Avoid_: drain, DRAIN_ACK, disconnect

**Withdrawal quiescence**:
The point when the **Relay instance** has no Visitor work, pending link reservations or committed link legs left on a withdrawn **Tunnel connection**. It sends `drain` even if the Endpoint still offers idle **Visitor credit**.
_Avoid_: idle, drained, Reported quiescence

**Managed drain**:
A **Control** request for a **Relay instance** to drop readiness and stop accepting new **Tunnel connections**, **Visitor streams** and **Endpoint links**. Existing work has one bounded grace period. The Relay keeps applying authorization and reporting until terminated. It cannot reopen.
_Avoid_: shutdown, withdrawal, Retiring

**Reported quiescence**:
A **Managed state document** with `draining: true` and `visitors: 0`. The count includes every in-flight TCP **Visitor** and each leg of every committed **Endpoint link** until retirement. No new work can commit after this report. Open **Tunnel connections** alone do not prevent it.
_Avoid_: Zero Tunnels, readiness, rollout completion, Withdrawal quiescence

**Infrastructure drain**:
Graceful process shutdown of a **Relay instance** or **Endpoint instance** initiated by its process supervisor. Distinct from a **Managed drain** and from Managed authorization or assignment removal.
_Avoid_: Retiring, authorization revocation, assignment removal

**Graceful shutdown**:
The bounded orderly-shutdown lifecycle where a **Relay instance** or **Endpoint instance** stops accepting new work and gives existing **Visitor streams** and **Endpoint links** a bounded window to finish before exit.
_Avoid_: Crash, readiness, Fast shutdown

**Fast shutdown**:
The orderly-shutdown lifecycle that skips the graceful-drain window while still sending a normal connection close before exit.
_Avoid_: Crash, Graceful shutdown

## Relationships

- A **Relay** can run as one or more **Relay instances**
- Each **Relay instance** mints exactly one **Relay runtime generation** at start
- A **Relay address** targets one **Relay**, which may be backed by more than one overlapping **Relay instance** during replacement
- The host part of a **Relay address** is a **Relay hostname**
- A **Relay hostname** identifies the public **Relay**, never an operator application
- A **Relay certificate** belongs to exactly one **Relay hostname**
- **Relay ACME** manages certificates only for the **Relay hostname**, driven by at most one **Certificate owner** per host
- A **Relay instance** uses its **Visitor listeners** for **Visitor** TLS and **Relay ACME** challenges, and its **Tunnel listeners** for **Tunnel connections**
- A **Relay instance** selects exactly one **Tunnel** for each routed **Public hostname** using its current **Authorization snapshot**
- A **Public hostname** is routed through exactly one **Tunnel** at a time
- **Public hostname authorization** belongs to exactly one **Tunnel**, which owns one or more explicit **Public hostnames**
- In **Managed mode**, each **Tunnel** has exactly one **Tunnel ID** within an **Authorization snapshot**
- A **Tunnel** authorizes one or more **Endpoint identities**
- A **Tunnel pool** belongs to exactly one **Tunnel** on one **Relay instance** and contains zero or more live **Tunnel connections** across any of that Tunnel's authorized **Endpoint identities**
- An **Endpoint** can run as one or more **Endpoint instances**
- An **Endpoint instance** uses one **Endpoint identity**. Several instances may share it. On a Relay the key can host for at most one **Tunnel** and call hosts on any number of Tunnels with explicit **Caller grants**
- `runewarp run` maintains one primary **Tunnel connection** per assigned **Relay address**, plus at most one **Candidate Tunnel connection** per address during replacement. `runewarp connect` tries one address at a time
- Each **Tunnel connection** connects one **Endpoint instance** to one **Relay instance**. Only hosting connections belong to a **Tunnel pool**
- A **Visitor** reaches a **Local backend** only as a **Visitor stream** carried over a **Tunnel connection**
- A **Peer** reaches a **Local backend** only as a **Flow** on an **Endpoint link**, which joins two **Tunnel connections** on one **Relay instance**
- An **Endpoint link** reaches exactly one **Endpoint identity** and carries **Flows** for every **Service** of it that admits the caller
- A **Forward** resolves its **Forward target** through a **Binding** and opens **Flows** to it
- Every **Flow** needs a **Caller grant** on the host's **Tunnel** and the host **Service**'s own `allow-peers`
- **Relay-authoritative routing** applies **Public hostname authorization** before **Service hostname matching**
- A **Service** has a unique **Service name** within its **Endpoint** and may serve **Visitors** by **Public hostname**, **Peers** by **Service name**, or both. It has at most one **Service target** per transport
- A Visitor-facing **Service** has one **TLS mode**. **TLS passthrough** leaves TLS termination to the **Local backend**. **Terminate mode** terminates Visitor TLS at the **Endpoint instance**. Peer flows carry application bytes unchanged
- Only a **Service** in **Terminate mode** has a **Service certificate**, from **Endpoint ACME** or from its own files
- **Hostname mirroring** repeats one explicit set of **Public hostnames** across **Tunnels** and **Services**, without requiring one-to-one grouping
- Every **Visitor stream** carries a **Canonical Visitor TCP tuple**, independent of **Visitor PROXY v2 ingress** and **Backend PROXY v2 emission**
- A **Managed session** belongs to exactly one **Relay instance** or **Endpoint instance**, has one **Managed session incarnation** per admitted downlink, receives snapshots keyed by **Revision**, and reports **Managed state documents**
- **Relay readiness** belongs to exactly one **Relay instance**
- **Withdrawal quiescence** applies to one withdrawn **Tunnel connection**; **Reported quiescence** applies to one **Relay instance** in a **Managed drain**

## Example dialogue

> **Dev:** "Two Relay processes are overlapping behind `relay.example.com` during a rollout. Are those two **Relays**?"
> **Domain expert:** "They are two **Relay instances** with distinct **Relay runtime generations** behind one **Relay address**."
>
> **Dev:** "If a user runs a local TLS wrapper on their laptop to reach a non-TLS service without any Runewarp credentials, is that an **Endpoint**?"
> **Domain expert:** "No. An **Endpoint** authenticates with an **Endpoint identity**. A party unauthenticated at **Relay** ingress reaching a **Public hostname** is a **Visitor**, even when it uses a local wrapper."
>
> **Dev:** "I started a second **Endpoint instance**. Did that create a second **Tunnel connection**?"
> **Domain expert:** "Yes. Each running daemon maintains its own primary **Tunnel connection** per configured **Relay address**."
>
> **Dev:** "Can `relay.example.com` also be a **Public hostname** for an app?"
> **Domain expert:** "No. That is the **Relay hostname**. Application traffic uses separate **Public hostnames**."
>
> **Dev:** "Is `relay.example.com:443` the **Relay hostname**?"
> **Domain expert:** "No. That is the **Relay address**. `relay.example.com` is the **Relay hostname** inside it."
>
> **Dev:** "Is `localhost:8443` the **Service**?"
> **Domain expert:** "No. The **Service** is the routing rule in `[[service]]`. `localhost:8443` is the **Local backend** it selects."
>
> **Dev:** "What changes when a **Service** switches its **TLS mode**?"
> **Domain expert:** "Under **TLS passthrough** the **Endpoint instance** forwards the TLS bytes unchanged and the **Local backend** terminates TLS. In **Terminate mode** the **Endpoint instance** terminates TLS and the **Local backend** receives plaintext."
>
> **Dev:** "If I enable **Visitor PROXY v2 ingress**, does the **Local backend** automatically get a PROXY header?"
> **Domain expert:** "No. **Visitor PROXY v2 ingress** only supplies the **Canonical Visitor TCP tuple** at the Relay. **Backend PROXY v2 emission** is opted in per **Service**."
>
> **Dev:** "If two **Endpoint instances** share a key, do they have the same **Endpoint identity**?"
> **Domain expert:** "Yes. The **Endpoint identity** is the pinned public key. There is no certificate to renew; only key rotation changes it."
>
> **Dev:** "What is the difference between **Withdrawal quiescence** and **Reported quiescence**?"
> **Domain expert:** "Withdrawal quiescence lets the Relay confirm one connection has finished its Visitor and link work. Reported quiescence tells Control the entire draining Relay instance has reached zero Visitors and zero committed link legs."
>
> **Dev:** "If **Relay readiness** fails, did the **Relay instance** crash?"
> **Domain expert:** "No. **Relay readiness** only controls whether new load-balanced ingress should land there. It drops during **Graceful shutdown**, **Managed drain**, and **Certificate maintenance**."
>
> **Dev:** "Why do both sides list `app.example.com`?"
> **Domain expert:** "That is **Hostname mirroring**. Under **Relay-authoritative routing**, the **Relay** checks **Public hostname authorization** to choose the **Tunnel**, and the **Endpoint** uses **Service hostname matching** to choose the **Service**, and a **Catch-all Service**, if configured, takes every admitted hostname no named Service matches."
>
> **Dev:** "My laptop reaches SSH on `home`. Can `home` now reach my laptop's database?"
> **Domain expert:** "Not by that. The laptop is a **Peer** calling `home` over its own **Endpoint link**. `home` needs its own **Caller grant** and the laptop's database **Service** must admit it, and then `home` opens a separate link."
>
> **Dev:** "Is `home/ssh` a **Service target**?"
> **Domain expert:** "No. `home/ssh` is a **Forward target**: a **Peer name** and a **Service name**. The **Service target** is the backend URL on `home`, such as `tcp://127.0.0.1:22`."

## Flagged ambiguities

- "Client" named the publishing component, its process, and generic TLS and QUIC clients. Resolved: the component is **Endpoint** and its process is **Endpoint instance**; lowercase "client" survives only as a transport role (TLS client, QUIC client, HTTP client).
- "Server" named the public component and generic transport servers. Resolved: the component is **Relay** and its process is **Relay instance**; lowercase "server" survives only as a transport role.
- "Peer" was on the Avoid list for **Endpoint**. Resolved: **Peer** now names an Endpoint authenticated to another Endpoint by exact key. Keep using **Endpoint** for the component; lowercase "peer" for a generic transport counterpart stays fine.
- "Target" named both a backend URL and `home/ssh`. Resolved: **Service target** is the backend URL, **Forward target** is the Peer and Service name.
- "Endpoint" was a generic word for any network target. Resolved: **Endpoint** is only the Runewarp component; use "address", "target", or "API" for the generic sense.
- "Serving snapshot" sat next to "Service certificate". Resolved: **Relay certificate snapshot**.
- "Public listener" and "Visitor PROXY v2 ingress" named the same listener two ways. Resolved: **Visitor listener**.
- The Relay component and one running process were easy to blur, and "worker" or "node" drifted in for hosts and processes. Resolved: **Relay** is the component, **Relay instance** is one running process, and **Relay runtime generation** distinguishes overlapping incarnations behind one **Relay address**; use "host" for the machine running cooperating Relay instances.
- The Endpoint component, one running process, and outside callers were easy to blur. Resolved: **Endpoint** is the authenticated Runewarp component carrying an **Endpoint identity**, **Endpoint instance** is one running process, and **Visitor** is an outside party unauthenticated at Relay ingress (including any local wrapper).
- "Proxy" was overloaded across PROXY protocol v2 headers, live forwarded streams, and external load balancers. Resolved: use **Visitor PROXY v2 ingress** and **Backend PROXY v2 emission** for PROXY protocol v2, and **Visitor stream** instead of "proxy" for a live forwarded connection.
- "Quiescent" stretched across Endpoint placement withdrawal and Relay Managed drain. Resolved: **Withdrawal quiescence** is per withdrawn **Tunnel connection**; **Reported quiescence** is a Managed **Relay instance** reporting `draining: true` and `visitors: 0` across Visitors and link legs.
- "Tunnel" blurred the configured routing unit with a live session. Resolved: **Tunnel** is the configured unit, **Tunnel connection** is the live session, **Tunnel pool** is the set of live connections for one Tunnel on one Relay instance, and **Tunnel ID** is the Managed-mode continuity key.
- "Relay hostname", "Relay address", and "Public hostname" were easy to blur. Resolved: **Relay hostname** names the Relay itself, **Relay address** is the Endpoint-dialed DNS hostname with an optional port (never an IP literal), and **Public hostname** names operator application traffic.
- "Service" and "Local backend" were used interchangeably. Resolved: **Service** is the Endpoint routing rule in `[[service]]`; **Local backend** is the TCP target it dials.
- Identities, presented certificates, and issuers were easy to blur. Resolved: **Endpoint identity** and **Relay identity** are durable pinned public keys carried by in-memory identity certificates; **Relay certificate** is the Tunnel listener leaf from **Relay ACME**, `runewarp relay cert`, or operator files; **Service certificate** is the Terminate-mode leaf from **Endpoint ACME** or the Service's own files. Core runs no certificate authority.
- "Readiness", "convergence", and shutdown modes were easy to blur. Resolved: **Relay readiness** is the Relay ingress-admission signal, **Endpoint readiness** is the Static-mode one-shot connect signal, **Endpoint assignment convergence** is Managed connection coverage, and **Graceful shutdown**, **Fast shutdown**, **Managed drain**, and **Infrastructure drain** each name a distinct lifecycle.
- "Control channel" and "managed service" blurred roles and transports. Resolved: **Control** is the external coordinator, **Managed session** is the live relationship, and **Core** avoids calling itself or Control a "managed service".
- "Hostname mirroring" and "Catch-all Service" were easy to treat as one cross-side mode. Resolved: Relay **Tunnels** always require explicit **Public hostnames**; Endpoints independently choose **Hostname mirroring**, a **Catch-all Service**, or named Services plus a **Catch-all Service**.
