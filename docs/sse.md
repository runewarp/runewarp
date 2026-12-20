# SSE profile

Runewarp uses one Server-Sent Events profile, on the Managed-session downlink: `GET /v1/relay/events` or `GET /v1/endpoint/events` over HTTP/2 to Control ([`managed.md`](managed.md#sse-framing)). Tunnel connections carry no SSE; their snapshots travel on the [Tunnel control stream](protocol.md#tunnel-control-stream).

This document owns the profile's rules. [`managed.md`](managed.md) states the downlink's payload, deadline start points, and failure handling. The profile uses standard SSE framing. It does not follow the browser EventSource connection lifecycle.

## Requests and responses

The subscriber sends a bodyless `GET` with `Accept: text/event-stream`. The publisher ignores `Accept`, because each event resource has one representation. A successful response is `200` with `Content-Type: text/event-stream`; a `charset` parameter is allowed. Any other status or media type fails the subscription.

## Framing

- `event:` sets the event type. `data:` lines join with `\n`. A blank line dispatches the event.
- An event with no type and empty data, such as the blank line after a comment, dispatches nothing.
- A line starting with `:` is a comment. Comments count as stream activity for the silence timeout but are never events, so they never satisfy a first-event deadline.
- `id` and `retry` are ignored. They cannot steer state, revision, or reconnect timing.
- Unknown fields are ignored, as the SSE grammar requires.
- Unknown event types fail the subscription. The only data event type is `snapshot`.
- Invalid UTF-8 or malformed framing fails the subscription.
- LF, CR, and CRLF line endings are accepted. The parser enforces size limits incrementally across fragmented chunks, so an oversized line fails before it completes.

## Limits

| Limit | Value |
| --- | --- |
| Unfinished line | **4 KiB** |
| Event type | **64 B** |
| Accumulated event data | **4 MiB** |

Exceeding a limit fails the subscription.

## Timing

| Window | Value | Notes |
| --- | --- | --- |
| First-event deadline | **60 s** | Ends when the first valid `snapshot` arrives. [`managed.md`](managed.md) defines when it starts. |
| Silence timeout | **60 s** | Any received bytes reset it, including comments |
| Keepalive comments | Every **20 s** on a quiet stream | Control must keep silence under 60 s; 20 s is recommended. |

## Delivery

Every data event is a full snapshot of the publisher's current state. There are no patches, no event history, and no `Last-Event-ID` replay. A new subscription always starts with the current snapshot, so a subscriber that missed events loses nothing by reconnecting.

## Versioning

The path version, `/v1/`, and the contract marker that [`managed.md`](managed.md#contract-marker) requires on the subscribe request and its response govern compatibility together. Snapshots carry no in-band version field. Within one marker, a publisher may add fields that an older subscriber can safely ignore. Any other change, including a new event type or a field whose absence changes behavior, is a coordinated cutover: it needs its own decision and a new marker before either side accepts it, and both sides upgrade together. The first marker, `runewarp-contract: 1`, was such a cutover inside `/v1/`, an explicit exception to the earlier rule that every incompatible change takes a new path version ([ADR 0020](adr/0020-coordinated-v1-cutover-and-contract-markers.md)). The current marker is `runewarp-contract: 2` ([ADR 0022](adr/0022-managed-contract-marker-2.md)).
