# Traces

Relay and Endpoint runtimes can export spans over OTLP/HTTP with protobuf encoding. Export is off by default and opts in with one top-level key:

```toml
otlp-traces-endpoint = "http://127.0.0.1:4318"
trace-sample-ratio = 0.1
```

Nothing leaves the process while `otlp-traces-endpoint` is unset. Any collector or backend that accepts OTLP/HTTP protobuf works.

## Configuration

- `otlp-traces-endpoint` is an `http` or `https` URL. Runewarp posts to it as given, or to `/v1/traces` when the path is empty or `/`, keeping any query. Credentials in the URL are rejected, and a rejected endpoint is never repeated in the error. `https` uses the system trust store.
- `trace-sample-ratio` is a number from `0` to `1`. It defaults to `1`, which exports every span. It requires `otlp-traces-endpoint`.
- Sampling is parent-based ratio sampling. Every Runewarp root span takes the ratio decision, and its child spans follow it.
- The first runtime in a process fixes trace export, like `log-format`.
- The standard `OTEL_EXPORTER_OTLP_TRACES_HEADERS` or `OTEL_EXPORTER_OTLP_HEADERS` environment variable adds request headers, such as a collector API key. The config keys set the endpoint, and each HTTP attempt times out after 10 seconds, whatever the other `OTEL_EXPORTER_OTLP_*` variables say.
- A successful start logs `INFO <role> trace export enabled: endpoint=<endpoint> sample-ratio=<ratio>` (where `<role>` is `relay` or `endpoint`). The logged endpoint omits any query.

## Export

- Finished spans wait in a bounded queue of 2,048 spans. When the queue is full, new spans are dropped. Span creation never waits for export.
- A background exporter sends batches of up to 512 spans every 5 seconds, or sooner when a batch fills.
- A failed export is retried a few times with backoff, then the batch is dropped. Each attempt has its own 10-second timeout, and the SDK checks its retry budget only before starting the next attempt, so one batch can take longer than 10 seconds. Failures log at `debug`, at most once per minute: `<role> trace export failed: <error> suppressed=<count>`, where the count is the failures since the last line.
- On exit the runtime flushes queued spans for up to 5 seconds.
- The exporter's HTTP client diagnostics never reach the log, at any `log-level`.
- Export never gates serving. An unreachable collector costs only failed requests on the exporter thread.

## Spans

Every span has the `service.name` resource attribute `runewarp-relay` or `runewarp-endpoint`, and `service.version` matching `runewarp --version`. Every Relay span also has the `service.instance.id` resource attribute set to the Relay runtime generation, the same value as `service_instance_id` on the `target_info` metric, so spans from overlapping generations stay distinct during a rollout. Endpoint spans have no `service.instance.id`.

| Span | Role | Starts | Ends | Attributes |
| --- | --- | --- | --- | --- |
| `visitor` | Relay | A Visitor TCP connection is accepted. | At placement on a Tunnel stream or at rejection, not when the Visitor stream closes. | `runewarp.outcome`, `runewarp.relay_generation` |
| `intake` | Relay | Child of `visitor`: PROXY v2 and ClientHello intake. | Intake completes, fails or times out. | |
| `route` | Relay | Child of `visitor`: Tunnel selection for the Public hostname. | A Tunnel connection is selected or the route is refused. | |
| `stream_open` | Relay | Child of `visitor`: waiting for Visitor stream credit. | The stream opens, or the open fails or times out. | |
| `tunnel_connection.handshake` | Relay | A Tunnel connection's QUIC handshake arrives, before handshake admission. | The connection is registered in a Tunnel pool or rejected. | `runewarp.outcome`, `runewarp.relay_generation` |
| `endpoint.tunnel_connect` | Endpoint | A primary or candidate Tunnel connection attempt starts. | The connection is established or the attempt fails. | `runewarp.outcome`, `runewarp.candidate` |
| `endpoint.visitor` | Endpoint | A Visitor stream is accepted. | The backend is connected or the stream is rejected. | `runewarp.outcome` |
| `managed.apply` | Both | A validated Managed snapshot starts applying. | The apply succeeds or is rejected. | `runewarp.outcome`, `runewarp.role` (`relay` or `endpoint`), `runewarp.revision` |

`runewarp.outcome` values:

- `visitor`: `placed`, `rejected`, `acme_challenge`, `shutdown`, `cancelled`.
- `tunnel_connection.handshake`: `accepted`, or a rejection reason from `runewarp_relay_tunnel_connections_rejected_total`: `unauthorized`, `handshake_failed`, `pool_full`, `shutdown`, or `cancelled`.
- `endpoint.tunnel_connect`: the outcome from `runewarp_endpoint_tunnel_connection_attempts_total`: `connected`, `resolution_failed`, `unauthorized`, `wrong_generation`, `failed`, or `cancelled`.
- `endpoint.visitor`: `connected`, `rejected`, `acme_challenge`, `cancelled`.
- `managed.apply`: `applied`, `rejected`, `cancelled`.

`cancelled` means the work ended without an outcome, for example when its task stopped.

Genuine Relay and Endpoint failures set span status ERROR, with no description, so error ratios and status filters count them without matching `runewarp.outcome`. Expected rejections, such as an unauthorized Endpoint or an unroutable Visitor, leave the status unset, as do success and `cancelled`. ERROR is set on:

- `tunnel_connection.handshake`: `handshake_failed`, including a handshake refused at the concurrent-handshake admission limit.
- `visitor` and its `stream_open` child: when the Tunnel stream open fails or times out (`stream_open_failed` on `runewarp_relay_visitors_rejected_total`). The `visitor` span records `runewarp.outcome` `rejected`; `stream_open` has no attributes. Every other Visitor rejection, such as a parse failure, intake timeout, unknown or unauthorized Public hostname, refused Visitor source (`source_not_allowed`), missing Tunnel connection or admission limit, leaves it unset.
- `endpoint.tunnel_connect`: `failed` and `resolution_failed`.
- `endpoint.visitor`: `rejected` because the Local backend connect failed, in passthrough and terminate modes. Every other rejection, such as no matching Service, intake timeout, parse failure or TLS termination failure, leaves it unset.
- `managed.apply`: `rejected`.

## Privacy

- Span attributes come only from code-enumerated values, the Relay runtime generation, Control revisions and the Endpoint candidate flag. They never carry hostnames, IP addresses, ports, Endpoint identities or Tunnel IDs.
- Log events are never attached to spans, so log message fields do not reach the collector. JSON log lines carry only the trace and span IDs, described under [Logs](#logs).
- Runewarp does not propagate trace context over the Tunnel. Correlate Relay and Control activity by Relay generation, revision and time.
- Spans from dependencies are never exported.

## Logs

Trace export does not change text log lines, and `log-level` does not affect which spans export.

With `log-format = "json"` and trace export on, a line emitted inside a sampled Runewarp span also carries two top-level keys, so the line links to its trace:

- `trace_id`: the span's trace ID, 32 lowercase hex digits.
- `span_id`: the span's ID, 16 lowercase hex digits.

The IDs come from the nearest enclosing Runewarp span, skipping spans from dependencies, so a dependency's line logged during a span's work carries that span's IDs too. Each span covers these lines:

- `visitor`: Relay lines from accept to placement or rejection, including admission saturation at accept, `rejected Visitor stream` warnings, route rejections and `relay route forwarded`. A line logged during `intake`, `route` or `stream_open`, such as `relay Visitor stream open failed`, carries that child's IDs.
- `tunnel_connection.handshake`: lines from handshake admission to registration or rejection, including handshake failures and `relay tunnel connection accepted`. The `relay tunnel connection unauthorized` warning comes from the QUIC connection driver, which runs outside the span because it outlives it, so that warning carries no IDs. The handshake failure line that follows it does.
- `endpoint.tunnel_connect`: lines from the start of an attempt to its result, including `endpoint tunnel connection connecting` and `endpoint tunnel connection connected`. QUIC socket and connection setup runs outside the span, because its drivers outlive it, so dependency diagnostics from that setup carry no IDs.
- `endpoint.visitor`: Endpoint lines from stream accept to backend connect or rejection, including `rejected stream` warnings and route rejections.
- `managed.apply`: a rejected apply's rejection lines.

Work after a span ends logs outside it: a placed Visitor's proxied traffic, ACME TLS-ALPN-01 challenge handshakes, the Endpoint's passthrough and termination lines after backend connect, an established Tunnel connection's later lines, and the address worker's report of a failed attempt. Lines outside every Runewarp span, lines inside a sampled-out span, and every line without trace export carry neither key.
