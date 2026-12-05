# Usage

Use this guide to install Runewarp, prepare certificates and identity keys, start the Relay and Endpoint, and verify traffic. Use [`docs/configuration.md`](configuration.md) for the full key reference, validation rules, and alternate config shapes, and [`docs/upgrading-v0.2-to-v0.3.md`](upgrading-v0.2-to-v0.3.md) if upgrading from v0.2.

## Choose a path

| Path | Best for | Next step |
| --- | --- | --- |
| Docker example | Proving the shipped topology end to end before adapting it | Follow [Evaluate with the Docker example](#evaluate-with-the-docker-example) |
| Recommended static deployment | Public Relay ACME plus TLS passthrough to a TLS backend | Follow [Operate a static deployment](#operate-a-static-deployment) |
| Managed mode | Relay or Endpoint driven by Control instead of static Tunnel / Relay lists | Configure root `control` per [`configuration.md`](configuration.md), copy [`examples/managed-relay.toml`](../examples/managed-relay.toml) or [`examples/managed-endpoint.toml`](../examples/managed-endpoint.toml), create the Relay key per [Managed Relay setup](#managed-relay-setup), and follow [`managed.md`](managed.md) |

## Before you start

Runewarp assumes:

- a public **Relay** reachable on its configured TCP `visitor-listeners` for Visitor TLS traffic and UDP `tunnel-listeners` for Endpoint Tunnel connections (both default to `["0.0.0.0:443"]`)
- one or more **Public hostnames** that resolve to the Relay
- a **Local backend** behind the **Endpoint**
- a decision about the Relay certificate path (`[acme]`, `runewarp relay cert`, or operator-supplied files) and, if any `[[service]]` uses `tls-mode = "terminate"`, the Service certificate path (`[acme]` or per-Service `cert-file` and `key-file`)

## Evaluate with the Docker example

The repository ships a tested example under [`examples/docker/`](../examples/docker/). Use it to verify the end-to-end path before writing your own config:

```bash
git clone https://github.com/runewarp/runewarp.git
cd runewarp
./scripts/docker-example smoke
```

Use [`examples/docker/README.md`](../examples/docker/README.md) for the full walkthrough and reset flow.

## Operate a static deployment

The recommended production starting point uses `[acme]` for the public Relay certificate and TLS passthrough to a TLS-terminating Local backend. This keeps application TLS keys and plaintext off the public Relay. Self-signed Relay certificates (`runewarp relay cert`) and Endpoint-side Terminate mode are covered at the relevant steps below.

### 1. Install Runewarp

```bash
cargo install --git https://github.com/runewarp/runewarp
```

Runewarp is one binary with role-specific subcommands:

```bash
runewarp --help
runewarp relay --help
runewarp serve --help
runewarp identity --help
```

### 2. Choose the Relay certificate path

Use Relay ACME when the Relay hostname is publicly routable. Use `runewarp relay cert` (or your own CA's certificate files) for private deployments or operator-managed trust.

| Path | When to use it | What to do |
| --- | --- | --- |
| Relay ACME (Let's Encrypt) | Publicly routable **Relay hostname** and system trust | Configure `[acme]` in `relay.toml` |
| Self-signed Relay cert | Private deployments with no CA to maintain | Run `runewarp relay cert --hostname relay.example.com` and copy `relay.crt` to each Endpoint's `ca-file` |
| Operator-supplied files | Existing private or public CA | Set `cert-file` and `key-file` in `relay.toml`; set Endpoint `ca-file` to your CA bundle if not in system roots |

Generate a self-signed Relay certificate and key (ECDSA P-256, mode `0644`/`0600`, no expiry):

```bash
runewarp relay cert --hostname relay.example.com
```

This writes `$XDG_DATA_HOME/runewarp/relay.crt` and `relay.key` by default (override with `--cert-file` and `--key-file`, or root `cert-file`/`key-file` in `relay.toml`). When `hostname` is already in `relay.toml` or `RUNEWARP_RELAY_HOSTNAME` is set, `--hostname` can be omitted. `runewarp relay cert` refuses to overwrite existing files; to rotate, delete both files, rerun `runewarp relay cert`, and distribute the new `relay.crt` to Endpoints.

Relay ACME first boot stays unready until one exclusive owner has working Relay-hostname TCP 443 challenge routing and a durable validated certificate. Protect the state directory with mode `0700`. The Relay and an Endpoint on the same host share the default `$XDG_STATE_HOME/runewarp/acme/`, so a shared `state-dir` you create by hand must also be `0700`. See [Relay certificates](relay-certificates.md#relay-acme-ownership).

### 3. Create the Endpoint identity

Create the Endpoint identity key:

```bash
runewarp identity init
```

This writes `$XDG_DATA_HOME/runewarp/identity.key` with mode `0600` and prints its fingerprint, `rwid_` followed by 64 lowercase hex characters. Pass `--key <path>` to use another path. Rerunning `init` leaves an existing valid key alone and refuses to overwrite an unreadable or invalid file.

Add the fingerprint to the Relay's `[[tunnel]]` block under `authorized-identities`.

To print only the fingerprint for scripts:

```bash
runewarp identity show
```

The fingerprint is `rwid_` and the SHA-256 of the key's DER SubjectPublicKeyInfo, so you can compute it without Runewarp:

```bash
key="${XDG_DATA_HOME:-$HOME/.local/share}/runewarp/identity.key"
openssl pkey -in "$key" -pubout -outform DER | openssl dgst -sha256 -r | awk '{print "rwid_" $1}'
```

In a script, capture the value under `set -eo pipefail`. A bare pipeline still prints `rwid_e3b0c442…b855`, the digest of empty input, when OpenSSL can't read the key:

```bash
set -eo pipefail
pin=$(openssl pkey -in "$key" -pubout -outform DER | openssl dgst -sha256 -r | awk '{print "rwid_" $1}')
```

`runewarp identity rotate` replaces the key atomically and prints the new fingerprint. Update `authorized-identities` on the Relay; a running Endpoint picks up the new key on its next reconnect.

### 4. If needed, choose the Service certificate path for Terminate mode

Skip this step when every `[[service]]` block uses the default `tls-mode = "passthrough"`.

If any `[[service]]` uses `tls-mode = "terminate"`, choose one of these mutually exclusive paths:

| Path | When to use it | What to do |
| --- | --- | --- |
| Endpoint ACME (`[acme]`) | Publicly routable **Public hostnames** and system trust | Add `[acme]` with `email = "..."` at the root of `config.toml` |
| Per-Service files | Private deployments, operator-managed certificates, or [wildcard](configuration.md#wildcard-public-hostnames) Services | Set `cert-file` and `key-file` on every Terminate-mode `[[service]]` block |

Core does not issue Service certificates. For private Terminate-mode certificates, issue them with a local CA tool such as `mkcert` or `step` (see [`docs/upgrading-v0.2-to-v0.3.md#3-issuing-new-private-service-certificates`](upgrading-v0.2-to-v0.3.md#3-issuing-new-private-service-certificates)) and distribute that CA certificate to Visitors.

Endpoint ACME does not block startup or Tunnel establishment while certificates are issued. Until a terminating hostname has a ready certificate, its TLS handshake fails closed with no fallback to passthrough. Each such hostname must be authorized on the Relay, resolve to the Relay, and be externally reachable on TCP 443 for TLS-ALPN-01.

### 5. Write the smallest practical config

The smallest practical setup is a Relay with explicit `hostnames` and an Endpoint with one **Catch-all Service** (also see [`examples/static-relay.toml`](../examples/static-relay.toml) and [`examples/static-endpoint.toml`](../examples/static-endpoint.toml)):

```toml
# /etc/runewarp/relay.toml
hostname = "relay.example.com"
readiness-listeners = ["127.0.0.1:9000"]
graceful-shutdown-duration = "60s"

[acme]
email = "admin@example.com"

[[tunnel]]
hostnames = ["app.example.com", "api.example.com"]
# Replace with `runewarp identity show` output.
authorized-identities = ["rwid_4f7b6f7a9b0f0d2b91e92c8a5df6a44e0123456789abcdef0123456789abcdef"]
```

```toml
# /etc/runewarp/config.toml
relays = ["relay.example.com"]

[[service]]
backend = "localhost:8443"
```

That Endpoint uses a **Catch-all Service**: the Relay owns explicit **Public hostname** authorization, while the sole Endpoint Service forwards every admitted hostname to one **Local backend**.

For static fanout, list 1 to 256 distinct Relay addresses in `relays`:

```toml
relays = ["relay-a.example.com", "relay-b.example.com"]

[[service]]
backend = "localhost:8443"
```

If you used `runewarp relay cert` (or a private Relay CA), add `ca-file` at the root of `config.toml`:

```toml
ca-file = "/etc/runewarp/relay.crt"
```

For per-hostname Endpoint routing, [wildcard Public hostnames](configuration.md#wildcard-public-hostnames) for dynamic subdomains, multiple Services or Tunnels, Terminate mode, defaults, and full key definitions, use [`docs/configuration.md`](configuration.md).

For Managed mode, keep Services and TLS mode local, replace `[[tunnel]]` or `relays` with root `control`, and implement the Control contract in [`managed.md`](managed.md).

### 6. Prepare DNS and deployment

Run the **Relay** on a machine with a public IP so **Visitors** and **Endpoint instances** can reach it:

- create an A/AAAA record for the **Relay hostname** pointing to that machine's public IP
- point each **Public hostname** at the **Relay hostname** with a CNAME (or directly at the same IP)
- allow Visitor and ACME traffic to reach every address in `visitor-listeners` over TCP (TCP 443 by default)
- for bursty Visitor traffic, check the kernel's listen-queue cap: each Visitor listener requests a backlog of 4,096 connections waiting for accept, and the kernel clamps it to `net.core.somaxconn` on Linux (default 4,096) or `kern.ipc.somaxconn` on macOS (default 128). On macOS, a burst beyond the cap resets connections before the Relay accepts them, so raise `kern.ipc.somaxconn` on a macOS Relay that takes bursts of more than 128 Visitors
- allow Endpoints to reach every address in `tunnel-listeners` over UDP (UDP 443 by default)
- if deploying behind NAT, a load balancer, or port mapping, preserve both transports and map their external ports to the configured listeners

### 7. Start the runtime

```bash
runewarp -c /etc/runewarp/relay.toml relay
runewarp -c /etc/runewarp/config.toml serve
```

`-c` / `--config` is global, so `runewarp relay -c /etc/runewarp/relay.toml` and `runewarp serve -c /etc/runewarp/config.toml` also work. When omitted, `runewarp relay` loads `$XDG_CONFIG_HOME/runewarp/relay.toml` and `runewarp serve` loads `$XDG_CONFIG_HOME/runewarp/config.toml` (if present). See [`docs/configuration.md`](configuration.md#runtime-config-discovery) for full discovery and override rules.

When one shared Relay config needs a per-process **Relay hostname**, `runewarp relay --hostname <HOSTNAME>` or `RUNEWARP_RELAY_HOSTNAME=<HOSTNAME>` overrides `hostname` before validation (`--hostname` > `RUNEWARP_RELAY_HOSTNAME` > `relay.toml`).

For a static CLI-only Endpoint with a Catch-all Service (repeatable `--relay`, up to 256 addresses; add `--ca-file <PATH>` for a self-signed or private-CA Relay):

```bash
runewarp serve \
  --relay relay-a.example.com \
  --relay relay-b.example.com \
  --backend 127.0.0.1:8443
```

For a managed CLI-only Endpoint:

```bash
runewarp serve \
  --control control.example.com \
  --backend 127.0.0.1:8443
```

CLI-only startup uses the default Endpoint identity key path (`$XDG_DATA_HOME/runewarp/identity.key`) and system trust unless `--ca-file` is passed. Use `config.toml` for custom identity paths, explicit Services, or Terminate mode.

### 8. Verify traffic

1. Point each **Public hostname** at the Relay.
2. Make a TLS request to the Public hostname.
3. Confirm the expected application answers.

Under **TLS passthrough**, the backend's own certificate appears. In **Terminate mode**, the Endpoint-presented Service certificate appears and the backend receives plaintext.

With Endpoint ACME, an immediate Terminate-mode handshake failure can mean issuance is still pending. Confirm that the Public hostname reaches the Relay on TCP 443 and is authorized and routed to the Endpoint; there is no temporary passthrough fallback.

## Managed Relay setup

A Managed Relay authenticates to Control with its own identity key, separate from any Endpoint key on the same host. It reads `identity-key` from `relay.toml`, or `$XDG_DATA_HOME/runewarp/relay-identity.key` when that key is omitted.

There is no `relay identity` command. `runewarp identity` without `--key` manages the Endpoint key (`identity.key`), so pass the Relay path explicitly:

```bash
runewarp identity init --key ~/.local/share/runewarp/relay-identity.key
runewarp identity show --key ~/.local/share/runewarp/relay-identity.key
```

`init` writes the key with mode `0600` and prints its fingerprint; `show` prints the fingerprint again. Register that fingerprint with Control. If `relay.toml` sets `identity-key`, pass the same path to `--key`. `runewarp identity rotate --key <path>` replaces the key; Control must accept the new fingerprint before the Relay's next connection attempt.

## Metrics

Set `metrics-listeners` in `relay.toml` or `config.toml` to serve Prometheus metrics on `GET /metrics`. The [metrics reference](metrics.md) lists every series with its type, unit, labels, and boundary.

## Traces

Set root `otlp-traces-endpoint` in `relay.toml` or `config.toml` to export spans to an OTLP/HTTP collector. `trace-sample-ratio` lowers the share of exported spans. The [traces reference](traces.md) lists every span with its boundaries and attributes.

## Runtime logs

At the default `log-level = "info"`, Runewarp logs runtime startup, readiness, Tunnel connection lifecycle, warnings, and errors to stderr. Set `log-level = "debug"` for successful Visitor routing and connection failure detail.

Set `log-format = "json"`, or pass `--log-format json` to `runewarp relay` or `runewarp serve`, when a log collector should parse lines without regexes. Each line is then one JSON object such as `{"timestamp":"2026-01-01T00:00:00.000000Z","level":"INFO","message":"relay runtime started: relay-generation=<uuid>"}`. The default `text` format is unchanged. See the [configuration reference](configuration.md#shared-root-keys-configtoml-and-relaytoml).

Each Relay runtime emits one INFO startup event before listener-ready or readiness events (`relay runtime started: relay-generation=<uuid>`). The value is the same canonical lowercase hyphenated UUIDv7 sent in that runtime's Tunnel event snapshots. Visitor routing outcomes and Tunnel connection `accepted`, `closed`, `unauthorized`, `failed`, and `dropped` events include `relay-generation=<uuid>` and `connection-id=<n>`, allocated once per accepted Visitor TCP connection or incoming Tunnel QUIC connection from one increasing process-wide `u64` sequence.

Key operator log lines use the `relay ` and `endpoint ` prefixes with `relay-generation=`, `relay-address=`, `relay-hostname=`, `endpoint-identity=`, and `role=relay`/`role=endpoint` fields (trace export startup keeps `endpoint=<url>`):

- Relay startup and listeners: `relay runtime started: relay-generation=<uuid>`, `relay visitor listener ready: bind-address=<addr>`, `relay tunnel listener ready: bind-address=<addr>`, `relay readiness listener enabled: bind-address=<addr> kind=tcp-probe-only`, `relay readiness gained`, `relay readiness lost`, `relay drain started`, `relay metrics listener enabled: bind-address=<addr>`, `relay trace export enabled: endpoint=<url> sample-ratio=<ratio>`.
- Endpoint startup and replacement: `endpoint ready: relay-address=<addr>`, `endpoint assignment convergence: status=<unconverged|partially-converged|converged>`, `endpoint metrics listener enabled: bind-address=<addr>`, `endpoint trace export enabled: endpoint=<url> sample-ratio=<ratio>`, `endpoint tunnel candidate starting: relay-address=<addr> replacement-generation=<uuid>`, `endpoint tunnel candidate joined: relay-address=<addr> relay-generation=<uuid>`, `endpoint tunnel candidate rejected: relay-address=<addr> reason=wrong-generation ...`, `endpoint tunnel handed over: relay-address=<addr>`.
- Relay task failures: ERROR `relay task panicked: task=<visitor-intake|tunnel-handshake>`, with that task's `relay-generation` and `connection-id` and never the panic message. The `runewarp` binary's panic report on stderr gives the thread and source location, also without the message ([security](security.md#panic-reports)). The Relay keeps serving.
- Admission and saturation: `relay admission saturated: scope=<scope> active-work=<n> limit=<n>` / `relay admission recovered: scope=<scope>`, `endpoint stream handlers saturated: active-work=<n> limit=<n>` / `endpoint stream handlers recovered`.

Existing levels are retained: Tunnel `accepted` and `closed` events are INFO; `unauthorized`, `failed`, and `dropped` are WARN; dropped-connection detail and stream-open diagnostics are DEBUG. Successful routes and routing rejections are DEBUG; unavailable routes are WARN.

If you enable `readiness-listeners` in `relay.toml`, probe those TCP listeners for ingress admission instead of probing the Visitor TLS port. Runewarp drops readiness immediately when Relay shutdown begins. `SIGTERM` and the first `Ctrl-C` use graceful shutdown; `SIGQUIT` on Unix or a second `Ctrl-C` escalates to fast shutdown.

The Endpoint uses the same signals. Graceful Endpoint shutdown withdraws every Tunnel connection from placement and lets in-flight Visitors finish for up to `graceful-shutdown-duration` (default `60s`); a second `Ctrl-C` or `SIGQUIT` closes immediately. A warning names any connection whose drain was not confirmed, and a Relay that breaks the withdrawal protocol makes the Endpoint exit nonzero.

## Troubleshooting

| Symptom | Likely cause | What to check |
| --- | --- | --- |
| No traffic reaches the backend | No active **Tunnel connection** | Confirm `runewarp serve` is running and can reach a Relay address listening on `tunnel-listeners` (UDP) |
| Endpoint cannot connect to the Relay | Wrong Relay trust path | Check root `ca-file` / `--ca-file` (for self-signed or private-CA Relays), or confirm the ACME/public-CA chain is in system roots |
| Relay drops a Public hostname | No `[[tunnel]]` entry grants **Public hostname authorization** | Check `tunnel[].hostnames` in `relay.toml`, or in Managed mode confirm Control published that hostname |
| Endpoint rejects the stream (the Visitor sees a TLS `unrecognized_name` alert, like an unauthorized hostname) | No matching `[[service]]` block | Check `service[].hostnames` in `config.toml`, or confirm the sole Service is intentionally Catch-all |
| Passthrough backend handshake fails | Backend is not terminating TLS | Confirm the backend behind a passthrough Service speaks TLS |
| Terminate-mode backend fails immediately | Backend still expects TLS after Endpoint termination | Confirm the matching `[[service]]` uses `tls-mode = "terminate"` and the backend speaks plaintext TCP |
| Managed Relay stays Unready | No successful Relay input apply yet | Confirm Control reaches the runtime and publishes a valid snapshot; see [`managed.md`](managed.md) |
| Managed Endpoint never dials | No successful Endpoint input apply yet, or empty assignment | Confirm Control publishes assignments and the Managed session is connected |
