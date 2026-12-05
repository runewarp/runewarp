<div align="center">
  <h1>
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="assets/runewarp-horizontal-on-dark.svg">
      <img src="assets/runewarp-horizontal-on-light.svg" alt="Runewarp" width="320">
    </picture>
  </h1>
  <p>
    <strong>
      Public ingress. Private by design.
    </strong>
  </p>
</div>

Runewarp is an ingress tunneling platform for securely exposing local services over outbound QUIC connections. Publish them without opening inbound ports at the Endpoint or exposing its public IP, while preserving end-to-end TLS by default in passthrough mode.

## Install

CLI from [crates.io](https://crates.io/crates/runewarp):
```bash
cargo install runewarp
```

> [!NOTE]
> crates.io releases are temporarily paused and may lag behind the latest release while Runewarp depends on the git-pinned [`runewarp/h3` fork](https://github.com/runewarp/h3), following [#253](https://github.com/runewarp/runewarp/issues/253). Meanwhile, use the Docker image or install from Git with `cargo install --git https://github.com/runewarp/runewarp`.

Container image from [Docker Hub](https://hub.docker.com/r/runewarp/runewarp):
```bash
docker pull runewarp/runewarp
```

Prebuilt archives from [GitHub Releases](https://github.com/runewarp/runewarp/releases), starting with v0.3.0, for macOS on Apple silicon (`aarch64-apple-darwin`) and Linux on x86-64 (`x86_64-unknown-linux-gnu`) and ARM64 (`aarch64-unknown-linux-gnu`). Each `runewarp-<version>-<target>.tar.gz` unpacks to one directory holding `runewarp`, `LICENSE`, `README.md` and `CHANGELOG.md`. Check downloads against the release's SHA-256 manifest and build provenance:
```bash
sha256sum --ignore-missing -c runewarp-<version>-sha256sums.txt
gh attestation verify runewarp-<version>-<target>.tar.gz --repo runewarp/runewarp
```

> [!NOTE]
> The Linux binaries need glibc 2.31 or newer: Debian 11+, Ubuntu 20.04+, RHEL or Rocky Linux 9+, Amazon Linux 2023 and Fedora 33+. musl distros such as Alpine aren't supported; use the Docker image there.

> [!NOTE]
> The macOS binary is ad hoc signed, not notarized, and needs macOS 11 or newer. Downloads with `curl` run as is. If you download the archive in a browser, Gatekeeper blocks the quarantined binary; clear the attribute after checking the download: `xattr -d com.apple.quarantine runewarp`.

## Get started

Choose the path that matches what you want to do:

- **Evaluate locally:** follow the tested [Docker example](examples/docker/README.md)
- **Operate a self-hosted deployment:** use the [operator guide](docs/usage.md), then the [configuration reference](docs/configuration.md)
- **Copy a starter config:** pick from [`examples/static-relay.toml`](examples/static-relay.toml), [`examples/static-endpoint.toml`](examples/static-endpoint.toml), [`examples/managed-relay.toml`](examples/managed-relay.toml), or [`examples/managed-endpoint.toml`](examples/managed-endpoint.toml)
- **Upgrade from v0.2:** follow the [v0.2 to v0.3 upgrade guide](docs/upgrading-v0.2-to-v0.3.md)
- **Understand the design:** start with [architecture](docs/architecture.md) and [security](docs/security.md)

## Goals

- **TLS passthrough ingress tunneling:** the Relay routes traffic by SNI without terminating TLS
- **Privacy-respecting by design:** the Relay never sees HTTP headers or application plaintext
- **Traverse NAT and firewalls:** the Endpoint uses outbound QUIC, so no port forwarding or public IP is required
- **Self-hostable and operator-controlled:** single Rust binary for both Endpoint (`runewarp serve`) and Relay (`runewarp relay`)
- **Remain operationally simple:** flat TOML config (`config.toml` and `relay.toml`), a handful of CLI commands, and no companion daemon or database

## Non-goals

- **Relay TLS termination:** the Relay never decrypts or re-encrypts Visitor traffic
- **HTTP-layer routing:** no path-based routing, header inspection, or Layer 7 awareness of any kind

## Compatibility

Runewarp is pre-1.0. Patch releases aim to stay low-risk, but minor releases may include breaking CLI or configuration changes. If you are upgrading from v0.2, see [`docs/upgrading-v0.2-to-v0.3.md`](docs/upgrading-v0.2-to-v0.3.md).

## Architecture

```mermaid
flowchart TD
    V[Visitor]
    E["Endpoint instance"]
    B["Local backend"]

    subgraph R["Relay"]
        direction TB
        P["Visitor listener<br/>TCP 443 by default / Visitor TLS"]
        S["SNI router<br/>select Tunnel by Public hostname"]
        U["Tunnel listener<br/>UDP 443 by default / QUIC/TLS"]
        T["Active Tunnel connection"]

        P -->|"read ClientHello + SNI"| S
        U -->|"accept and authenticate"| T
        S -->|"open stream"| T
    end

    V -->|"Visitor TLS for a Public hostname"| P
    E -->|"establish QUIC/TLS"| U
    T -->|"deliver encrypted stream"| E
    E -->|"select Service and proxy"| B
```

Visitors connect to the public Relay over TLS, and each Endpoint instance keeps one or more long-lived QUIC Tunnel connections back to one or more configured Relay addresses. The Relay routes by SNI and forwards the encrypted stream to the selected Endpoint, which then proxies it to the local backend. A Service can opt into Terminate mode when the Endpoint, not the backend, should terminate TLS. See [`docs/architecture.md`](docs/architecture.md) for the detailed transport view. An opt-in `http-redirect-listeners` key lets the Relay answer plaintext HTTP for authorized Public hostnames with a redirect to HTTPS, without forwarding anything through a Tunnel. Relay listener keys (`visitor-listeners`, `tunnel-listeners`, `readiness-listeners`, `metrics-listeners`, `http-redirect-listeners`) take an array of 1 to 8 distinct socket addresses sharing the same runtime and admission limits; see the [configuration reference](docs/configuration.md).

## Comparison

How Runewarp compares to other tunnel tools:

### vs [ngrok](https://ngrok.com/)

A managed gateway focused on developer workflows, edge routing, and traffic policy.

- **Runewarp Relay only operates on TLS:** no edge traffic policy, header inspection, or request transformation on the public Relay.
- **ngrok edge-side workflows:** managed policy, routing, and developer ergonomics are part of the platform.

### vs [Cloudflare Tunnel](https://developers.cloudflare.com/tunnel/)

A managed connector into Cloudflare's edge, with routing and platform features built around that edge.

- **Runewarp is fully operator-run:** open source on both the Endpoint and Relay, self-hosted public ingress.
- **Cloudflare fits managed-edge workflows:** CDN, WAF, Access, DDoS protection, and other platform features come with the service.

### vs [Tailscale Funnel](https://tailscale.com/docs/features/tailscale-funnel)

A tailnet-based way to publish a local service publicly without exposing the device IP.

- **Runewarp works with custom domains:** explicit Relay-side hostname ownership and no dependency on a tailnet, the Tailscale daemon, or `*.ts.net` names.
- **Funnel for existing Tailscale users:** the relay stays out of plaintext and the workflow is convenient when you already use that ecosystem.

### vs [rathole](https://github.com/rathole-org/rathole)

A simple, open-source client/server tunneling tool whose config model and simple client/server architecture helped inspire Runewarp.

- **Runewarp keeps routing explicit:** one QUIC/TLS Tunnel connection per effective Relay address and Relay-authoritative routing by Public hostname. Configuration may be static or delivered over a separate Managed session to Control; Visitor traffic never shares that session.
- **rathole supports more protocols today:** service tokens, UDP forwarding, and more transport options.

## Documentation

### Start here

- [Docker example](examples/docker/README.md): verify the complete topology locally
- [Operator guide](docs/usage.md): install, configure, start, verify, and troubleshoot
- [Upgrading from v0.2 to v0.3](docs/upgrading-v0.2-to-v0.3.md): CLI, flat config, path, and certificate migration steps

### Examples

- [`examples/static-relay.toml`](examples/static-relay.toml): standalone Static Relay config
- [`examples/static-endpoint.toml`](examples/static-endpoint.toml): standalone Static Endpoint config
- [`examples/managed-relay.toml`](examples/managed-relay.toml): standalone Managed Relay config
- [`examples/managed-endpoint.toml`](examples/managed-endpoint.toml): standalone Managed Endpoint config

### Operators

- [Configuration reference](docs/configuration.md): config shapes, keys, defaults, and validation
- [Metrics](docs/metrics.md): opt-in Prometheus series, labels, and boundaries
- [Traces](docs/traces.md): opt-in OTLP span export, sampling, and span boundaries
- [Architecture](docs/architecture.md): system structure, data paths, and current limits
- [Security](docs/security.md): trust boundaries, visibility, certificates, and deployment trade-offs
- [Relay certificates](docs/relay-certificates.md): Relay certificate sources, Endpoint trust, Service certificates, and Relay ACME ownership

### Protocol specifications

- [Tunnel protocol](docs/protocol.md): Tunnel wire behavior and runtime invariants
- [Managed-session protocol](docs/managed.md): normative Control contract and interoperability checklist
- [SSE profile](docs/sse.md): event-stream rules shared by the Tunnel and Managed-session links

### Contributors and maintainers

- [Contributing](CONTRIBUTING.md): development checks and documentation expectations
- [Release guide](docs/release-guide.md): human release and recovery runbook
- [Release automation](docs/release-automation.md): CI, publication gates, and artifact lineage

### Roadmap

- [Roadmap](docs/roadmap.md): forward-looking themes and live work

## License

Licensed under Apache License, Version 2.0 ([`LICENSE`](LICENSE)).
