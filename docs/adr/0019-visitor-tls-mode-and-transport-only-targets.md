# Visitor TLS mode and transport-only targets

Accepted under [Public QUIC - Spec: Config and identity cutover](https://github.com/runewarp/runewarp/issues/532).

A `[[service]]` states three things with three keys. `visitor-hostnames` is required and lists the hostnames it serves; `["*"]` alone is the **Catch-all Service**. `visitor-tls` picks the **TLS mode**: `"passthrough"` (the default) or `"terminate"`. `backend` names only the transport to the **Local backend**: `tcp://HOST:PORT`. `udp://` is reserved for Public QUIC, and every other scheme is rejected. `--service HOST[,HOST...]=TARGET[,key=value...]` follows the same shape, with `'*=TARGET'` as the Catch-all and `visitor-tls` as an option.

In v0.3 `tls-mode` set the TLS mode beside a scheme-less `backend`, and unreleased work then moved it into the target scheme (`tcp://` for Terminate mode, `tls://` for TLS passthrough). In both, a Service with no hostnames was the Catch-all. Public QUIC adds Visitor protocols beside TLS, so one scheme can no longer say both how Runewarp reaches the backend and what it does with the Visitor's TLS. Splitting them lets a target name the transport alone, lets later specs add Visitor keys without new schemes, and makes the Catch-all something an operator writes rather than gets by leaving a key out.

The change is a hard break in the v0.4 lockstep release, with no dual parsing, alias or migration hint. `tls://`, `tls-mode` and `hostnames` fail as an unsupported scheme or an unknown field. Public QUIC records its own decision on Visitor protocols and refers back to this one.

## Considered options

- **Keep the scheme as the TLS mode (`tcp://` Terminate, `tls://` passthrough).** We shipped this unreleased and dropped it: QUIC Visitors would need more schemes for the same backends, and `tcp://` meaning "terminate" reads as a transport, not a TLS choice.
- **Default `visitor-tls` to `terminate`.** Rejected: passthrough keeps the Visitor's TLS end to end and needs no certificate, so it is the safe default.
- **Keep the Catch-all as the Service without hostnames.** Rejected: an omitted key that widens routing to every admitted hostname is easy to write by mistake.
- **Add `visitor-tls = "off"` now.** Deferred to the spec that gives it a meaning.

## Consequences

- A `tcp://` Service without `visitor-tls` passes TLS through, so a plain-HTTP backend must set `visitor-tls = "terminate"`.
- The Catch-all can only pass TLS through, since terminating needs a certificate for each hostname.
- `"*"` is checked before the hostname parser, so it can never be read as a malformed wildcard, and it must be the only entry in its list.

## Amendment, 14 December 2026

Forward mode adds a second audience to a Service, so `visitor-hostnames` is no longer always required. A Service needs `visitor-hostnames`, `allow-peers` or both. A Service with `allow-peers` has a `name`, required exactly then, which peers use to reach it. A peer-only Service has no Visitor TLS and no Visitor routing, and an omitted `visitor-hostnames` still never means the Catch-all.

`udp://` is no longer reserved only for Public QUIC: a Service for peers may list one `tcp://` and one `udp://` backend, as may a Forward's `listen`. Visitor routing still needs a TCP backend, and there is still no public UDP listener. `--service` reads an item that starts with a URL as peer-only, such as `tcp://127.0.0.1:22,name=ssh,allow-peers=laptop`.
