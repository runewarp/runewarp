# Metrics

Relay and Endpoint runtimes can serve Prometheus metrics in OpenMetrics text format. Metrics are off by default and opt in with `metrics-listeners` (1 to 8 distinct literal socket addresses) at the root of `relay.toml` or `config.toml`:

```toml
# relay.toml
metrics-listeners = ["127.0.0.1:9100"]

# config.toml
metrics-listeners = ["127.0.0.1:9101"]
```

Runewarp makes no outbound calls for metrics. Any collector that scrapes Prometheus or OpenMetrics text works.

## Scrape listener

- `GET /metrics` returns `200` with `application/openmetrics-text; version=1.0.0; charset=utf-8`. Every other method or path returns `404`.
- At most 4 scrape connections are open at once. Further connections close immediately.
- Each connection serves one request and closes. A connection still open after 5 seconds is closed.
- The listener has no authentication or TLS. Bind it to loopback or a private network.
- IPv6 listeners set `IPV6_V6ONLY`, so IPv4 and IPv6 wildcard addresses can share a port and a lone IPv6 listener never accepts IPv4 or IPv4-mapped peers.
- A bind failure never stops the runtime. It logs `ERROR <role> metrics listener disabled: config-key=metrics-listeners bind-address=<address>: bind failed: <error>` (where `<role>` is `relay` or `endpoint`) and disables only that listener, leaving any other configured metrics listeners and the runtime running. A successful bind logs `INFO <role> metrics listener enabled: bind-address=<address>`.
- The Relay keeps the listener open through graceful shutdown and Managed drain. A Managed Relay runtime keeps it open after a drain completes, while it keeps reporting, and closes it when the runtime returns.

## Guarantees

- Every runtime owns its own series. Two runtimes in one process never share values.
- Counters start at zero when a runtime starts and reset with each new runtime, including a new runtime in the same process. They are operational and best-effort, never a usage ledger.
- Gauges are atomics updated where state changes. A scrape only reads atomics: it takes no locks and never walks Tunnel pools.
- Labels come only from values enumerated in code. Series never carry hostnames, IP addresses, Endpoint identities or Tunnel IDs, so the series count per role is fixed.
- Metric names, types, units and label values are a public contract. Changes follow changelog discipline.

## Identity series

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `runewarp_build_info` | info | `version`, `revision`, `role` (`relay`, `endpoint`), `mode` (`static`, `managed`) | Crate version, full build commit (empty when unknown), role and admission mode. |
| `target_info` | info | `service_name`, `service_version`, `service_instance_id` | OpenTelemetry resource attributes. `service_name` is `runewarp-relay` or `runewarp-endpoint`. `service_version` matches `runewarp --version`. On a Relay, `service_instance_id` is the Relay runtime generation, so overlapping generations during a rollout stay distinct. Each Endpoint runtime mints its own UUIDv7. |

## Relay

| Metric | Type | Unit | Labels | Boundary |
| --- | --- | --- | --- | --- |
| `runewarp_relay_ready` | gauge | | | `1` while the Relay admits new ingress, the same state the readiness probe reports. It does not need `readiness-listeners`. `0` before the first Managed apply, during certificate maintenance, and from the start of shutdown or drain. |
| `runewarp_relay_draining` | gauge | | | `1` from the start of orderly shutdown or a Managed drain. It never returns to `0`. |
| `runewarp_relay_tunnel_connections` | gauge | | | Live Tunnel connections, including caller-only connections. Counted from admission during join until the Relay observes the close. |
| `runewarp_relay_tunnels_connected` | gauge | | | Tunnels with at least one live hosting connection. Each Tunnel counts once, however many connections host for it. A withdrawn host counts until its connection closes. Caller-only connections never count here, only in `runewarp_relay_tunnel_connections`. For hosting counts per Tunnel in Managed mode, use the [Relay state document](managed.md#managed-state-documents). |
| `runewarp_relay_tunnel_connections_accepted_total` | counter | | | Connections admitted during join, including callers with no hosting role. |
| `runewarp_relay_tunnel_connections_rejected_total` | counter | | `reason` | Tunnel connections refused before registration. `unauthorized`: the identity check failed or the connection has neither an allowed hosting role nor a caller grant. `handshake_failed`: QUIC, TLS, HTTP/3, WebTransport or control-stream setup failed or timed out, or the pending-handshake limit was full. `pool_full`: a Tunnel connection admission limit was full. `shutdown`: the Relay had stopped accepting, or shutdown interrupted the handshake. |
| `runewarp_relay_tunnel_connections_closed_total` | counter | | `reason` | Accepted connections that ended. `closed`: the peer closed with WebTransport session code 0 (carried as its mapped HTTP/3 code) or QUIC `NO_ERROR`, or the connection closed locally, including after Endpoint withdrawal. `dropped`: any other end, such as a peer error code, an idle timeout or a reset. `replaced`: an Authorization replacement (a Managed apply or a Static config reload) revoked its Endpoint identity. `shutdown`: Relay shutdown or Managed drain closed it. |
| `runewarp_relay_tunnel_connection_duration_seconds` | histogram | seconds | | Lifetime of each accepted connection, from registration to close. Buckets: 1, 10, 60, 300, 1800, 3600, 21600, 86400 and 604800 seconds. |
| `runewarp_relay_visitors_accepted_total` | counter | | | Visitor TCP connections accepted from a Visitor listener, before any admission check. Every accepted Visitor ends as exactly one rejection, one placement, or one ACME TLS-ALPN-01 challenge for the Relay hostname (counted by `runewarp_acme_events_total`), so once Visitors settle, accepted equals rejected plus placed plus challenges. |
| `runewarp_relay_visitors_rejected_total` | counter | | `reason` | Visitors dropped before placement. `admission_visitor_global`, `admission_visitor_source`, `admission_pending_stream_open`, `admission_active_routed_stream`: that admission limit was full. `admission_pending_stream_open_per_tunnel` counts refusals at the [per-Tunnel pending limit](protocol.md#relay-admission-and-overload) before global admission, summed across Tunnels. `admission_acme_challenge`: an ACME TLS-ALPN-01 challenge for the Relay hostname found every challenge slot in use. `intake_timeout`: the PROXY v2 header and ClientHello did not arrive within the intake deadline. `parse_failed`: the PROXY v2 header was malformed or came from an untrusted peer, or the ClientHello was malformed, incomplete, oversized or had no valid SNI. `unknown_relay_hostname`: the ClientHello named the Relay hostname without offering ACME TLS-ALPN-01, or offered it with no ACME TLS config. `unauthorized_hostname`: no Tunnel authorizes the Public hostname. It also counts a Visitor routed under an Authorization snapshot that a replacement superseded before placement, even when the new snapshot still authorizes the hostname, so this reason can rise briefly during Managed updates and Static config reloads. `source_not_allowed`: the canonical Visitor source IP is outside the winning Tunnel's `visitor-networks` allowlist. `no_tunnel_connection`: the Tunnel has no live connection. `stream_open_failed`: opening the Tunnel stream failed or hit the stream-open deadline. `certificate_not_serving`: the managed Relay certificate was not serving. `shutdown`: shutdown or drain started before placement. |
| `runewarp_relay_visitors_placed_total` | counter | | | Visitors whose Tunnel stream opened and that registered as active work. |
| `runewarp_relay_visitors_closed_total` | counter | | `outcome` | Placed Visitors that ended. `ok`: both directions finished cleanly. `error`: either direction failed, such as a reset. `cancelled`: an Authorization replacement, shutdown or drain aborted the Visitor, or shutdown closed its Tunnel connection. |
| `runewarp_relay_visitors_active` | gauge | | | Placed Visitors that have not ended. |
| `runewarp_relay_visitor_duration_seconds` | histogram | seconds | | Lifetime of each placed Visitor, from TCP accept to close. Buckets: 0.01, 0.1, 1, 10, 60, 300, 1800, 3600, 21600 and 86400 seconds. |
| `runewarp_relay_visitor_stream_open_duration_seconds` | histogram | seconds | | Time to open the Tunnel stream, observed for placed Visitors. Failed opens count as `stream_open_failed`. Buckets: 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5 and 5 seconds. |
| `runewarp_relay_visitor_bytes_total` | counter | bytes | `direction` | Visitor stream bytes the destination writer accepted, counted after each successful write. `from_visitor`: written to the Tunnel stream, including the buffered ClientHello. `to_visitor`: written to the Visitor socket. Both are the Visitor's TLS records. See [Bandwidth](#bandwidth). |
| `runewarp_relay_http_redirects_total` | counter | | `outcome` | Plaintext connections on `http-redirect-listeners`, counted once each when they end, or when refused. `redirected` (`308`), `unauthorized_hostname` (`421` for an unknown, revoked or Relay hostname), `source_not_allowed` (`421` for a canonical Visitor source IP outside the winning Tunnel's `visitor-networks`; the response matches `unauthorized_hostname`), `disabled` (`421` for a hostname whose Tunnel has `http-redirect` off; the response matches `unauthorized_hostname`), `bad_request` (`400`), `not_ready` (`503`), `admission_limited` (closed by the redirect pool), `timeout` (closed at the 5 s deadline), `parse_failed` (unparsable or oversized head, or an untrusted or malformed PROXY v2 header), `io_error`. Never counted as Visitors. Zero while the listener is off. |
| `runewarp_relay_http_redirects_active` | gauge | | | Admitted HTTP redirect connections that have not ended. |
| `runewarp_relay_admission_in_use` | gauge | | `limit` | Work holding an aggregate admission limit. `visitor_global`, `quic_handshake_global`, `pending_stream_open`, `active_routed_stream`, `tunnel_connection_global`, `acme_challenge`, `link_global` (committed [Endpoint links](protocol.md#endpoint-links)), `pending_link` (link setups in flight). |
| `runewarp_relay_admission_limit` | gauge | | `limit` | Effective limit after file-descriptor sizing. The in-use values plus `visitor_source`, `tunnel_connection_per_tunnel` and `tunnel_connection_per_endpoint_identity`. Neither gauge includes the per-Tunnel pending limit because authorization changes can enable or disable it after startup. |
| `runewarp_relay_link_requests_total` | counter | | `outcome` | Requests for an [Endpoint link](protocol.md#endpoint-links) from joined callers, counted once each when the Relay answers. `opened`: the link was committed. `unavailable`: the destination is unknown, offline or closed to the caller, which the caller cannot tell apart. `timeout`: no host accepted in time. `busy`: a link limit was full. `too_small`: a leg cannot carry a link packet. `cancelled`: the caller gave up first. |
| `runewarp_relay_link_packets_dropped_total` | counter | | `reason` | Link packets dropped on this Relay's Tunnel connections. See [Link packet drops](#link-packet-drops). |
| `runewarp_relay_config_reloads_total` | counter | | `outcome` | Config reloads requested by `SIGHUP`, one per reload that ran. `applied`: valid, and its Tunnels or manual certificate changed live state. `unchanged`: valid, equivalent to the running Tunnels, and the same certificate chain. `rejected`: the file failed to read, parse or validate, or changed a restart-only key; the running config stays. `ignored`: a Managed Relay, which takes Tunnels from Control. Requests discarded once shutdown starts are not counted. See [Config reload](configuration.md#config-reload). |
| `runewarp_relay_managed_session_connected` | gauge | | | Managed mode only. `1` once a validated snapshot arrives on the active downlink, `0` while the session reconnects. |
| `runewarp_relay_managed_session_events_total` | counter | | `event` | Managed mode only. `snapshot`, `applying`, `applied`, `rejected`, `superseded`, `reconnecting`, matching the Managed-session log events. |
| `runewarp_relay_certificate_expiry_timestamp_seconds` | gauge | seconds | | Expiry of the serving Relay certificate as a Unix timestamp. From the manual certificate leaf, or the current ACME snapshot. Absent until a certificate is known. |
| `runewarp_acme_events_total` | counter | | `event` | Relay certificate ACME events. `ownership_acquired`, `certificate_installed` (a new serving certificate fingerprint), `failure`, `maintenance_started`, `challenge_handled` (a TLS-ALPN-01 connection reached the Relay and took a challenge slot; one over budget counts as `admission_acme_challenge` instead). |

Per-source, per-Tunnel and per-Endpoint-identity limits have no in-use series. Their usage is per key, and keys are never labels.

## Endpoint

| Metric | Type | Labels | Boundary |
| --- | --- | --- | --- |
| `runewarp_endpoint_tunnel_connections` | gauge | | Tunnel connections that completed establishment and have not ended, including candidate connections. |
| `runewarp_endpoint_tunnel_connection_attempts_total` | counter | `outcome` | Every primary and candidate attempt. `connected`, `resolution_failed`, `unauthorized` (the Relay refused the Endpoint identity), `wrong_generation` (a candidate reached the wrong Relay runtime), `failed` (any other failure). |
| `runewarp_endpoint_visitor_credit_available` | gauge | | Idle permit-backed Visitor credit currently offered to Relays, summed over every connection. |
| `runewarp_endpoint_stream_handlers_active` | gauge | | Visitor streams holding a stream-handler permit, from stream acceptance until both stream halves drop. Idle credit plus active handlers never exceeds `max-visitor-streams`. |
| `runewarp_endpoint_visitors_handled_total` | counter | | Visitor streams a Relay opened that reached this Endpoint instance, including ones rejected. |
| `runewarp_endpoint_visitors_rejected_total` | counter | `reason` | Visitor streams dropped before reaching a Local backend. `no_service`: no Service matches the Public hostname. `intake_timeout`: the Runewarp framing and ClientHello did not arrive within the intake deadline. `parse_failed`: the framing or ClientHello was malformed. `tls_termination_failed`: a Terminate-mode Service had no TLS config for the hostname, or its TLS handshake failed or timed out. `saturated`: every stream-handler permit was in use, so the stream was reset. |
| `runewarp_endpoint_visitors_active` | gauge | | Visitor streams inside a stream handler, from acceptance until the handler returns. |
| `runewarp_endpoint_backend_connect_duration_seconds` | histogram | | Time to connect to the Local backend, for successful connects. Same buckets as `runewarp_relay_visitor_stream_open_duration_seconds`. |
| `runewarp_endpoint_backend_connect_failures_total` | counter | | Local backend connects that failed or hit the connect deadline. |
| `runewarp_endpoint_backend_bytes_total` | counter | `direction` | Bytes at the Local backend socket. `to_backend`: written to the socket, including any regenerated PROXY v2 header. `from_backend`: read from the socket. TLS records under TLS passthrough, plaintext in Terminate mode. See [Bandwidth](#bandwidth). |
| `runewarp_endpoint_config_reloads_total` | counter | `outcome` | Config reloads requested by `SIGHUP`, one per reload that ran. `applied`: valid, and its Services or Service certificates changed the live Services snapshot. `unchanged`: valid, with the same Services and certificate chains as the running ones. `rejected`: the file or a Service certificate failed to read, parse or validate, or the file changed a restart-only key; the running Services stay. `ignored`: never counted by the Endpoint, which reloads in both modes; exported so both roles share one outcome set. Requests discarded once shutdown starts are not counted. See [Config reload](configuration.md#endpoint-reload). |
| `runewarp_endpoint_peer_link_setups_total` | counter | `outcome` | Links this Endpoint tried to set up for its Forwards, counted once each however many Relays it tried. `ready`: the link was proven both ways. `unavailable`: no joined Relay had an open path to the peer. `timeout`: the setup budget ran out. `busy`: a link limit was full. `too_small`: a path cannot carry a link packet. `mismatch`: another key answered for the peer. |
| `runewarp_endpoint_peer_flows_refused_total` | counter | `reason` | Flows refused, as the refusing side counts them. On a host: `unknown_service`, `denied` (its `allow-peers` does not admit the caller), `missing_transport`, `header` (malformed or late), `unready` (the link was unproven, recovering or withdrawn), `backend` (the Local backend could not be reached) and `revoked` (a reload ended an open flow). On either side: `busy` (a flow, conversation or descriptor limit was full). |
| `runewarp_endpoint_peer_messages_dropped_total` | counter | `reason` | UDP messages dropped between a link and its flows. `early`: arrived before its flow's header, or for a flow never opened. `late`: arrived for a flow that ended. `oversized`: over 1,200 bytes. `pending`: sent while its conversation was still being set up. `overrun`: the flow's socket or queue was full. `malformed`: no valid flow ID or size check. |
| `runewarp_endpoint_peer_check_events_total` | counter | `event` | [Size checks](protocol.md#size-checks) on links this Endpoint calls or hosts. `sent`: a challenge, repeats included. `unanswered`: a challenge with no answer within a second. `recovering`: this end found that full-size packets no longer cross. `retired`: a recovery deadline passed and closed the link. |
| `runewarp_endpoint_peer_checks_dropped_total` | counter | `reason` | Size-check messages that did nothing. `stale`: older than one already seen, or past its deadline. `excess`: beyond the answer or recovery rate. `unsent`: the link was closing. |
| `runewarp_endpoint_link_packets_dropped_total` | counter | `reason` | Link packets dropped on this Endpoint's Tunnel connections. See [Link packet drops](#link-packet-drops). |

The `endpoint stream handlers saturated` warning reports this active count as `active-work`.

## Link packet drops

Both roles count the link packets they drop, on the sending or the receiving side of a Tunnel connection. A link's own QUIC sends lost TCP data again, so some `excess` is how a busy link finds its rate. Lost UDP messages stay lost.

| `reason` | Side | Meaning |
| --- | --- | --- |
| `oversized` | Sending | Larger than the connection carries whole now. The link's [size checks](protocol.md#size-checks) then retire it unless the size comes back. |
| `excess` | Sending | Over the [paced rate](protocol.md#webtransport-session) for links, or the send buffer is full. |
| `retired` | Either | The link or the connection has ended. |
| `malformed` | Receiving | Another session, no valid context ID, or a packet not in the one form links use. |
| `unknown` | Receiving | A context ID that was never announced. |
| `pending` | Receiving | The link was offered but not yet accepted. |
| `overrun` | Receiving | The Endpoint reads link packets slower than they arrive. |

## Bandwidth

Byte counters are operational and best-effort. They are not usage accounting and must not be used for billing: they reset with each runtime, a scrape can miss the last increments before a process exits, and the two roles count at different boundaries.

- The Relay counts Visitor stream bytes. It includes the buffered ClientHello and every forwarded TLS record, and excludes the incoming PROXY v2 prefix, the Runewarp framing prefix on the Tunnel stream, and QUIC and Tunnel TLS overhead.
- The Endpoint counts at the Local backend socket, which also carries the regenerated PROXY v2 header for Services that opt in.
- Peer traffic is in neither: the Relay cannot read it, and a flow's backend socket is not a Visitor's.
- Each write counts only the bytes the destination accepted. A partial write counts its accepted part, and bytes moved before a cancellation, reset or half-close stay counted.
