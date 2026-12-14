# Docker example

This is the fastest way to see Runewarp working end to end. It runs one **Relay**, one **Endpoint**, one **Tunnel**, and a **Catch-all Service** that forwards both `app.example.test` and `api.example.test` to Caddy.

## What you'll verify

- the Relay routes only explicit **Public hostnames**
- the Endpoint uses one sole **Catch-all Service**
- public TLS stays opaque to Runewarp and is terminated by the backend
- both containers run from environment variables alone (`RUNEWARP_RELAY_TUNNELS`, `RUNEWARP_SERVICES` and friends in [`docker-compose.yml`](docker-compose.yml)), with no `relay.toml` or `config.toml`
- the self-signed Relay certificate path (`runewarp relay cert`) and Endpoint identity provisioning (`runewarp identity init`) work in a containerized environment

## Topology

```mermaid
flowchart TD
    V["Local Visitor"]
    E["Endpoint instance"]
    B["Caddy (Local backend)<br/>terminates TLS"]

    subgraph R["Relay"]
        direction TB
        P["Visitor listener<br/>localhost:8443 -> TCP 443 / Visitor TLS"]
        S["SNI router<br/>select Tunnel by Public hostname"]
        U["Tunnel listener<br/>UDP 443 / QUIC/TLS"]

        P -->|"read ClientHello + SNI"| S
        S -->|"open stream on active Tunnel"| U
    end

    V -->|"https://app.example.test:8443<br/>https://api.example.test:8443"| P
    E -->|"dials QUIC/TLS Tunnel connection<br/>to tunnel.example.test:443"| U
    U -->|"deliver encrypted stream<br/>for app.example.test or api.example.test"| E
    E -->|"Catch-all Service -> caddy:443"| B
```

The example uses:

- `tunnel.example.test` as the **Relay hostname**
- `app.example.test` and `api.example.test` as the routed **Public hostnames**
- Caddy as the TLS-terminating **Local backend**

## Prerequisites

- Docker
- Docker Compose
- Ruby
- `curl`

## Prepare the example

From the repository root:

```bash
./scripts/docker-example prepare
```

`./scripts/docker-example prepare`:

- builds the local `runewarp/runewarp:local` image
- runs `runewarp relay cert --hostname tunnel.example.test` inside a short-lived container with its own writable `XDG_DATA_HOME`
- runs `runewarp identity init` inside a short-lived container with its own writable `XDG_DATA_HOME`
- copies the Relay certificate and key (`relay.crt`, `relay.key`), the single Endpoint identity key (`identity.key`), and a copy of `relay.crt` for the Endpoint's `ca-file` into the `data` trees under `examples/docker/generated/relay` and `examples/docker/generated/endpoint`
- derives the Endpoint identity fingerprint from the key (the SHA-256 of its DER SubjectPublicKeyInfo in the `rw1` Bech32m form) and writes it to `examples/docker/.env` as `ENDPOINT_IDENTITY`, which Compose interpolates into the Relay's `RUNEWARP_RELAY_TUNNELS` item
- normalizes those runtime files for the distroless `nonroot` containers used by the example, so the stack boots cleanly on Linux CI without keeping extra staging trees in the repository
- creates persistent, world-writable `state` directories under `examples/docker/generated/relay` and `examples/docker/generated/endpoint` for `XDG_STATE_HOME`, next to the `data` trees mounted as `XDG_DATA_HOME`, so the containers use default material paths; the Endpoint mounts its `data` read-only, while the Relay's is writable because the Relay creates its [transport key file](../../docs/security.md#relay-transport-keys) there

The Compose file defaults to the locally built `runewarp/runewarp:local` image for both the `relay` and `endpoint` services. Every Runewarp setting is an environment variable in the Compose file; change `RUNEWARP_SERVICES` or `RUNEWARP_RELAY_TUNNELS` there to try other routing.

To smoke a published image instead, pass `--image-ref`:

```bash
./scripts/docker-example smoke --image-ref docker.io/runewarp/runewarp:<12-char-commit>
```

The helper expects an image built from `main` after the `rw1` identity form landed ([#537](https://github.com/runewarp/runewarp/pull/537)), since it writes the Endpoint identity in that form, with `runewarp relay`, `runewarp relay cert`, `runewarp run`, and `runewarp identity init`. For an older image, such as `v0.3.0`, run the example from a checkout of that image's commit or tag.

This helper is intentionally example-specific. For a normal operator setup, run `runewarp relay cert --hostname ...` on the machine that will run the Relay and `runewarp identity init` on the machine that will run the Endpoint, then place the resulting material in the usual data locations described in [`docs/usage.md`](../../docs/usage.md) and [`docs/configuration.md`](../../docs/configuration.md). The example helper just stages those same artifacts into `examples/docker/generated` so Compose can mount them.

Use `./scripts/docker-example prepare --reset` when you want to discard generated state and rebuild it cleanly.

## Start the stack

```bash
docker compose -f examples/docker/docker-compose.yml up -d
```

The stack contains:

- `relay`: the public Runewarp **Relay** (`runewarp relay`)
- `endpoint`: the Runewarp **Endpoint** (`runewarp run`)
- `caddy`: the TLS-terminating backend

The example publishes only the Relay's Visitor TCP listener on `localhost:8443` for local testing. Its UDP Tunnel listener stays inside the Docker network, where the example Endpoint can reach it. A real deployment must expose the configured UDP listener to remote Endpoints as described in [`docs/usage.md`](../../docs/usage.md).

## Verify the example

The quickest end-to-end verification is:

```bash
./scripts/docker-example smoke
```

`./scripts/docker-example smoke` resets the stack, prepares fresh state, starts the containers, waits for Caddy's local CA, verifies both hostnames over TLS, sends the Relay and the Endpoint `SIGHUP` with `docker compose kill -s HUP` and waits for each logged config reload, and then shuts the stack back down. Add `--image-ref docker.io/runewarp/runewarp:<tag>` when you want the same end-to-end proof against a published image lineage.

If you want to keep the stack running and inspect it manually:

```bash
curl --cacert examples/docker/generated/caddy/root.crt \
  --resolve app.example.test:8443:127.0.0.1 \
  https://app.example.test:8443/

curl --cacert examples/docker/generated/caddy/root.crt \
  --resolve api.example.test:8443:127.0.0.1 \
  https://api.example.test:8443/
```

## Reset and cleanup

```bash
docker compose -f examples/docker/docker-compose.yml down --volumes --remove-orphans
./scripts/docker-example prepare --reset
```

## Where to go next

- [`docs/usage.md`](../../docs/usage.md) for the operator workflow
- [`docs/configuration.md`](../../docs/configuration.md) for config shapes and key reference
- [`docs/architecture.md`](../../docs/architecture.md) for the routing model behind this example
