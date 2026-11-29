# Rename Server and Client to Relay and Endpoint

Runewarp Core renames **Server** to **Relay** and **Client** to **Endpoint** in one hard break before v0.3, with no aliases, compatibility shims, or migration hints. "Relay" and "Endpoint" are paired as in iroh and fit future consume and peer-to-peer use where an Endpoint is not always a publishing client. They also remove the overload on "Client", which blurred the publishing component, one running process, an outside **Visitor**, and generic TLS, QUIC, and HTTP transport clients, while "Server" blurred the public Runewarp component with generic transport servers.

## Considered options

- **Keep Server and Client.** Rejected because "Client" already collided with Visitor and transport-level clients, and becomes wrong as soon as Endpoints consume services or connect peer-to-peer.
- **Rename to Edge/Agent or Gateway/Connector.** Rejected because "Edge" and "Gateway" imply Layer 7 or TLS-terminating infrastructure that Runewarp avoids, while "Agent" and "Connector" describe a publish-only daemon. "Relay" and "Endpoint" match what each component is.
- **Keep compatibility aliases or automatic migration hints.** Rejected because Runewarp is pre-1.0, and dual spellings split CLI parsing, config loaders, wire parsers, tests, and documentation across two vocabularies. One clean break before v0.3 keeps every interface single-minded.

## Consequences

- Every Core interface breaks together before v0.3: CLI subcommands and flags, TOML tables and keys, default XDG paths and certificate filenames, `RUNEWARP_RELAY_HOSTNAME`, Managed HTTP/2 paths and JSON fields, Prometheus metrics, OpenTelemetry spans and attributes, runtime log fields, and public Rust library APIs. Old CLI subcommands and TOML tables/keys fail through existing unknown-subcommand and unknown-field errors, old default directories and certificate filenames are not detected, Managed inputs ignore old field names (failing when required new fields are omitted), and Managed state reports emit only the new names. The full frozen v0.3 contract lives in [`docs/v0.3-naming-contract.md`](../v0.3-naming-contract.md).
- "Endpoint" stops being used generically for arbitrary network targets. Use "address", "target", or "API" for the generic sense; **Endpoint** refers only to the Runewarp component. OpenTelemetry trace export is the sole kept exception: `otlp-traces-endpoint` matches OpenTelemetry's own setting name (`OTEL_EXPORTER_OTLP_TRACES_ENDPOINT`) and takes a URL, and its startup log line keeps `endpoint=<url>`.
- Lowercase `client` and `server` survive only as transport roles (TLS client, QUIC server, HTTP client), never as Runewarp component names.
- Derived terms move with the rename: Relay hostname, Relay address, Relay identity, Relay certificate, Relay CA, Relay ACME, Relay certificate snapshot, Relay readiness, Relay runtime generation, Relay-authoritative routing, Visitor listener, Endpoint identity, Endpoint ACME, Endpoint readiness, Endpoint assignment convergence, Service certificate, and Service CA.
- **Tunnel** keeps its name, Tunnel HTTP/3 paths (`/v1/tunnel/events`, `/v1/tunnel/session`, `/v1/tunnel/withdrawal`) and Tunnel event-stream JSON stay unchanged, and the pinned public-key identity text form (64 lowercase hex characters of DER SubjectPublicKeyInfo SHA-256) stays unchanged.
- `CONTEXT.md` continues to describe the current implementation until the rename code ships; the drafted v0.3 glossary changes live in [`docs/v0.3-naming-contract.md`](../v0.3-naming-contract.md) until then.
