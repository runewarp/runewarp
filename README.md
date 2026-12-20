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

Runewarp lets you publish a local app over HTTPS and reach private TCP and UDP services on your other machines. Both use the same outbound QUIC connections to a Relay. Your machines can stay behind NAT without opening inbound ports.

- [Publish a web app](#static-run-your-own-relay) on a Public hostname. Visitors use an ordinary TLS client.
- [Reach a private Service](#reach-a-private-service) such as SSH, a database or a UDP game server. Only authorized Endpoints can connect, with no Public hostname.

## Why Runewarp

- **No inbound ports:** the Endpoint dials out over QUIC, so it works behind NAT and firewalls without port forwarding or a public IP.
- **Public ingress:** the Relay reads the hostname in the TLS handshake and forwards encrypted traffic. TLS ends at your backend by default, or at the Endpoint for [plain-HTTP apps](docs/usage.md#terminate-tls-on-the-endpoint).
- **Private forwarding:** the Relay routes by Endpoint identity. The two Endpoints encrypt the Service name and traffic end to end. Both the Relay and the host Service must admit the caller.
- **Self-hosted:** one Rust binary runs both the Endpoint (`runewarp run`) and the Relay (`runewarp relay`), on infrastructure you control.
- **Operationally simple:** flat TOML config (`config.toml` and `relay.toml`), a handful of CLI commands, and no companion daemon or database.
- **Deliberately not Layer 7:** no path-based routing, header inspection, or request transformation on tunneled traffic. The only exception is the opt-in HTTP-to-HTTPS redirect listener, which reads plaintext HTTP requests to answer them with a redirect.

## Quickstart

> [!IMPORTANT]
> These examples use the v0.4 CLI on `main`. The [v0.3.0 release](https://github.com/runewarp/runewarp/releases/tag/v0.3.0) predates Forward mode. To try it before v0.4, use the same build of `main` on the Relay and both Endpoints. Managed mode also needs a compatible Control server.

[Install](#install) `runewarp` on each host first. Upgrading from v0.3? Follow the [v0.3 to v0.4 upgrade guide](docs/upgrading-v0.3-to-v0.4.md). From v0.2, start with the [v0.2 to v0.3 guide](docs/upgrading-v0.2-to-v0.3.md) before you create any keys, so your Endpoint keeps its enrolled identity.

Runewarp has two runtime roles:

- an **Endpoint** hosts Services, calls another Endpoint's Services, or does both. Use `runewarp run` for a daemon or `runewarp connect` for one TCP connection.
- a **Relay** (`runewarp relay`) routes Visitor TLS by hostname and pairs Endpoints for private calls.

You can run both yourself (**Static mode**), or point your Endpoint at a **Control** server that assigns its Relays (**Managed mode**).

For SSH, skip to [Reach a private Service](#reach-a-private-service). The next two examples publish a plain-HTTP app on `127.0.0.1:8080` as `https://app.example.com`. Its `visitor-tls=terminate` option puts the Service in Terminate mode: the Endpoint gets a certificate from Let's Encrypt (`--acme`), terminates Visitor TLS, and forwards plaintext TCP to the app. If your app serves its own TLS, drop the option and point at its TLS port, such as `tcp://127.0.0.1:8443`, and TLS passes through untouched.

### Static: run your own Relay

You need:

- a Linux host with a public IPv4 address for the Relay
- TCP 443 and UDP 443 open on that host
- an A record for the Relay (`relay.example.com`) pointing at the host
- a CNAME for each Public hostname (`app.example.com`) pointing at `relay.example.com`

1. On the Endpoint host, create its identity. This prints a fingerprint such as `rw1faak…`. (`runewarp run` also creates it on first start, but the Relay needs the fingerprint first.)

   ```bash
   runewarp identity init
   ```

2. On the Relay host, write `~/.config/runewarp/relay.toml`, pasting the fingerprint:

   ```toml
   hostname = "relay.example.com"

   [acme]
   email = "admin@example.com"  # optional

   [[tunnel]]
   visitor-hostnames = ["app.example.com"]
   allow-hosts = ["<your rw1 Endpoint fingerprint>"]
   ```

   Then start it. The Relay gets its certificate from Let's Encrypt on first boot and binds port 443, which needs root or `CAP_NET_BIND_SERVICE` on Linux (see the [operator guide](docs/usage.md#1-prepare-dns-and-the-network)):

   ```bash
   runewarp relay
   ```

   Or skip the file and pass the same settings as flags:

   ```bash
   ENDPOINT=rw1faak...  # your Endpoint fingerprint
   runewarp relay --hostname relay.example.com --acme \
     --tunnel "app.example.com=$ENDPOINT"
   ```

3. On the Endpoint host, start the Endpoint:

   ```bash
   runewarp run --relays relay.example.com --acme \
     --service app.example.com=tcp://127.0.0.1:8080,name=app,visitor-tls=terminate
   ```

   `endpoint ready: relay-address=relay.example.com:443` means the Tunnel connection is up. HTTPS works once `endpoint acme certificate issued: public-hostname=app.example.com` follows, which needs `app.example.com` to resolve to the Relay with TCP 443 open. With `--acme`, the Endpoint registers an account with Let's Encrypt and accepts its terms, and the issued hostname appears in public Certificate Transparency logs. A self-signed Relay (`runewarp relay cert`) also needs `--ca-file relay.crt`.

4. From anywhere, check that your app answers:

   ```bash
   curl https://app.example.com/
   ```

### Managed: connect to a Control

Your Control operator enrolls your Endpoint, assigns it Relays, and points Public hostnames at those Relays. You keep your Services and backends in your own `config.toml`.

1. Create the Endpoint identity and send the printed `rw1` fingerprint to your Control operator. It is a public key fingerprint, so it is safe to share. (`runewarp run` also creates it on first start and logs the fingerprint.)

   ```bash
   runewarp identity init
   ```

2. Ask your Control operator for the Control address (`hostname` or `hostname:port`; HTTPS, 443 by default) and the Public hostnames assigned to you, then start the Endpoint:

   ```bash
   runewarp run --control control.example.com --acme \
     --service app.example.com=tcp://127.0.0.1:8080,name=app,visitor-tls=terminate
   ```

   If Control uses a private CA, add `--ca-file <path>` and read [Managed trust](docs/usage.md#trust-for-control-and-relays) first: it replaces system roots for every Relay too.

3. Wait for `endpoint assignment convergence: status=converged` (Tunnel connections are up), then `endpoint acme certificate issued: public-hostname=app.example.com` (HTTPS is ready).

4. Check that your app answers on an assigned Public hostname:

   ```bash
   curl https://app.example.com/
   ```

The Endpoint needs outbound TCP to Control (the port in `control`, 443 by default) and outbound UDP to each assigned Relay (443 unless Control assigns another port). It needs no inbound ports.

Every flag also has an environment variable, which suits containers and service managers. This starts the same Static Endpoint:

```bash
RUNEWARP_RELAYS=relay.example.com RUNEWARP_ACME=true \
  RUNEWARP_SERVICES=app.example.com=tcp://127.0.0.1:8080,name=app,visitor-tls=terminate runewarp run
```

Terminate mode forwards plaintext TCP and adds no HTTP forwarding headers such as `X-Forwarded-Proto`, so an app that builds absolute URLs may need its public `https://` URL configured. Repeat `--service` for more apps, or list them in `RUNEWARP_SERVICES` separated by spaces or newlines. For config files, TLS passthrough, running under Docker, logs, and troubleshooting, continue with the [operator guide](docs/usage.md).

### Reach a private Service

Here `laptop` reaches SSH on `home` through a [Static Relay](#static-run-your-own-relay). Neither Endpoint needs a Public hostname. On each Endpoint, run `runewarp identity init` for a new key or `runewarp identity show` for an existing one. Replace each fingerprint placeholder below with the full `rw1` value.

1. In `relay.toml`, let `laptop` call `home` and [reload the Relay](docs/usage.md#reload-the-relay-config). If `home` already hosts a Tunnel, add `allow-peers` to that Tunnel.

   ```toml
   [[tunnel]]
   allow-hosts = ["<home's rw1 fingerprint>"]
   allow-peers = ["<laptop's rw1 fingerprint>"]
   ```

2. On `home`, offer SSH to `laptop` alone:

   ```bash
   runewarp run --relays relay.example.com --peer laptop=rw1... \
     --service tcp://127.0.0.1:22,name=ssh,allow-peers=laptop
   ```

3. On `laptop`, connect:

   ```bash
   ssh -o ProxyCommand='runewarp connect --relays relay.example.com --peer home=rw1... home/ssh' me@home
   ```

   Or keep a local port open and use `ssh -p 2222 me@localhost` from another terminal.

   ```bash
   runewarp run --relays relay.example.com --peer home=rw1... \
     --forward tcp://localhost:2222=home/ssh
   ```

See [Reach a peer](docs/usage.md#reach-a-peer) for UDP, config files, Managed mode and limits.

## Install

Runewarp is a single `runewarp` binary for macOS on Apple silicon and Linux on x86-64 and ARM64, including Alpine through static musl release archives, plus 32-bit Raspberry Pi OS on a Pi 2 or later through an ARMv7 release archive. Pick one channel.

**Homebrew** (macOS on Apple silicon, Linux x86-64/ARM64; add `--HEAD` to build `main` from source):

```bash
brew install runewarp/tap/runewarp
```

**Arch Linux** (AUR): `runewarp-bin` is the prebuilt binary, `runewarp` builds the release from source, and `runewarp-git` builds `main`.

```bash
yay -S runewarp-bin
```

**Debian and Ubuntu** (use `arm64` on ARM64):

```bash
curl -LO https://github.com/runewarp/runewarp/releases/download/v0.3.0/runewarp_0.3.0_amd64.deb
sudo apt install ./runewarp_0.3.0_amd64.deb
```

**Fedora, RHEL, and Rocky Linux** (use `aarch64` on ARM64):

```bash
sudo dnf install https://github.com/runewarp/runewarp/releases/download/v0.3.0/runewarp-0.3.0-1.x86_64.rpm
```

**Nix** (macOS on Apple silicon, Linux x86-64/ARM64; `nix run github:runewarp/runewarp/v0.3.0 -- --version` tries it without installing):

```bash
nix profile install github:runewarp/runewarp/v0.3.0
```

**Docker** (see [Run in Docker](docs/usage.md#run-in-docker)):

```bash
docker pull runewarp/runewarp:0.3
docker run --rm runewarp/runewarp:0.3 --version
```

**From source** (needs a Rust toolchain):

```bash
cargo install --git https://github.com/runewarp/runewarp --branch main --locked
```

To pin the same build across hosts, replace `--branch main` with `--rev` followed by the full commit SHA. For the v0.3.0 release use `--tag v0.3.0` instead.

Then check the install with `runewarp --version` (the Docker block runs its own check).

<details>
<summary>Release archives, checksums, and platform requirements</summary>

The [v0.3.0 release](https://github.com/runewarp/runewarp/releases/tag/v0.3.0) also carries `runewarp-0.3.0-<target>.tar.gz` archives for `aarch64-apple-darwin`, `x86_64-unknown-linux-gnu`, and `aarch64-unknown-linux-gnu`. Each unpacks to one directory holding `runewarp`, `LICENSE`, `README.md`, and `CHANGELOG.md`; put `runewarp` on your `PATH`. From v0.4.0, releases add static musl and ARMv7 archives, every archive holds `LICENSE-APACHE` and `LICENSE-MIT` in place of `LICENSE`, and Linux archives also hold the systemd units:

| Archive target | Platform | Needs |
| --- | --- | --- |
| `aarch64-apple-darwin` | macOS on Apple silicon | macOS 11 or newer |
| `x86_64-unknown-linux-gnu` | Linux x86-64 | glibc 2.31 or newer |
| `aarch64-unknown-linux-gnu` | Linux ARM64 | glibc 2.31 or newer |
| `x86_64-unknown-linux-musl` | Linux x86-64, including Alpine | nothing: static musl binary, from v0.4.0 |
| `aarch64-unknown-linux-musl` | Linux ARM64, including Alpine | nothing: static musl binary, from v0.4.0 |
| `armv7-unknown-linux-gnueabihf` | 32-bit Linux on ARMv7 or newer: Raspberry Pi OS on a Pi 2 or later, Debian armhf | glibc 2.31 or newer, from v0.4.0 |

Check a downloaded archive or Linux package against the release's SHA-256 manifest and build provenance (substituting the filename you downloaded):

```bash
sha256sum --ignore-missing -c runewarp-0.3.0-sha256sums.txt
gh attestation verify runewarp-0.3.0-x86_64-unknown-linux-gnu.tar.gz --repo runewarp/runewarp
```

- **Linux:** the glibc binaries and `.deb`/`.rpm` packages need glibc 2.31 or newer: Debian 11+, Ubuntu 20.04+, RHEL or Rocky Linux 9+, Amazon Linux 2023, and Fedora 33+. On Alpine, including Alpine LXC containers and Alpine on a 64-bit Raspberry Pi, use a `*-unknown-linux-musl` archive from v0.4.0 on: it's statically linked, so it also runs on any other Linux distribution. v0.3.0 has no musl build; use the Docker image on Alpine for it.
- **32-bit Raspberry Pi OS:** from v0.4.0, the `armv7-unknown-linux-gnueabihf` archive runs on Raspberry Pi OS Bullseye or newer and Debian 11+ armhf on a Pi 2 or later, including a Pi 3 or Zero 2 W on the 32-bit image. It's an archive only, with no `.deb`, `.rpm` or Docker image. ARMv6 boards (Pi Zero, Zero W and Pi 1) aren't supported: the binary needs ARMv7 instructions and stops with an illegal instruction there. 64-bit Raspberry Pi OS uses the `aarch64` builds.
- **macOS:** the binary is ad hoc signed, not notarized, and needs macOS 11 or newer. Downloads with `curl` run as is. If you download the archive in a browser, Gatekeeper blocks the quarantined binary; clear the attribute after checking the download: `xattr -d com.apple.quarantine runewarp`.
- **crates.io:** publishing is paused, so `cargo install runewarp` still installs v0.2.

</details>

## Compatibility

Runewarp is pre-1.0. Patch releases aim to stay low-risk, but minor releases may include breaking CLI or configuration changes, each with an upgrade guide: [v0.3 to v0.4](docs/upgrading-v0.3-to-v0.4.md) and [v0.2 to v0.3](docs/upgrading-v0.2-to-v0.3.md).

v0.4 Relays and Endpoints require hybrid post-quantum key exchange (TLS 1.3 with X25519MLKEM768) on Tunnel connections and Managed sessions, and v0.4 changes the Tunnel and Managed contracts, so v0.3 and v0.4 can't work together in any combination. Upgrade Control, Relays and Endpoints together. See [Crypto provider and key exchange](docs/security.md#crypto-provider-and-key-exchange).

## Architecture

Each Endpoint dials out to the Relay. The diagram follows application traffic once those Tunnel connections are up.

```mermaid
flowchart LR
    V["Visitor"] -->|"TLS over TCP"| R["Relay"]
    C["Calling Endpoint"] <-->|"Encrypted link packets"| R
    R -->|"Visitor stream"| H["Hosting Endpoint"]
    R <-->|"Encrypted link packets"| H
    H -->|"Visitor TLS or plaintext TCP"| A["Web app"]
    H <-->|"TCP or UDP"| B["Private backend"]
```

For a **Visitor**, the Relay selects a Tunnel by the Public hostname in the TLS ClientHello. The Endpoint selects the Service and passes TLS through or terminates it locally.

For a **private call** to `home/ssh`, the caller resolves `home` to a pinned key. The Relay checks the caller's grant and forwards encrypted packets to that identity. Only the Endpoints see `ssh`. The host checks the Service's own grant before contacting the backend.

See [Architecture](docs/architecture.md) for both data paths and [Configuration](docs/configuration.md) for routing and access rules.

## Comparison

How Runewarp compares to other tunnel tools:

### vs [ngrok](https://ngrok.com/)

A managed gateway focused on developer workflows, edge routing, and traffic policy.

- **Runewarp Relay only operates on TLS:** layer 4 source scoping only, with no layer 7 edge traffic policy, header inspection, or request transformation on the public Relay.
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

- **Runewarp keeps routing explicit:** the Relay routes Visitors by Public hostname and private calls by exact Endpoint identity. Control can supply assignments and grants over a separate Managed session. Traffic stays on the Tunnel connections.
- **rathole exposes public UDP ports and has more transport options:** Runewarp carries UDP between Endpoints, not from public Visitors.

## Documentation

### Operators

- [Operator guide](docs/usage.md) covers installation, identity, Static and Managed setup, [private forwarding](docs/usage.md#reach-a-peer), Docker, logs and troubleshooting
- [Configuration reference](docs/configuration.md): config shapes, keys, defaults, and validation
- [Run under a service manager](docs/service-manager.md): the packaged systemd units, credentials, overrides, upgrades, and removal, and the macOS Homebrew service
- [Upgrading from v0.3 to v0.4](docs/upgrading-v0.3-to-v0.4.md): `run`, target URLs, flags and environment variables, ACME, hostname, and key exchange changes
- [Upgrading from v0.2 to v0.3](docs/upgrading-v0.2-to-v0.3.md): CLI, flat config, path, certificate, and telemetry migration
- [Relay certificates](docs/relay-certificates.md): Relay certificate sources, Endpoint trust, Service certificates, and Relay ACME ownership
- [Metrics](docs/metrics.md): opt-in Prometheus series, labels, and boundaries
- [Traces](docs/traces.md): opt-in OTLP span export, sampling, and span boundaries
- [Docker example](examples/docker/README.md): a tested local Relay, Endpoint, and backend

### Example configs

- [`examples/static-endpoint.toml`](examples/static-endpoint.toml): Static Endpoint
- [`examples/static-relay.toml`](examples/static-relay.toml): Static Relay
- [`examples/managed-endpoint.toml`](examples/managed-endpoint.toml): Managed Endpoint
- [`examples/managed-relay.toml`](examples/managed-relay.toml): Managed Relay

### Design

- [Architecture](docs/architecture.md): system structure, data paths, and current limits
- [Security](docs/security.md): trust boundaries, visibility, certificates, and deployment trade-offs
- [Architecture decision records](docs/adr/): why the design is the way it is

### Protocol specifications

- [Tunnel protocol](docs/protocol.md): Tunnel wire behavior and runtime invariants
- [Managed-session protocol](docs/managed.md): normative contract for Control implementers
- [SSE profile](docs/sse.md): event-stream rules for the Managed-session downlink

### Contributors and maintainers

- [Contributing](CONTRIBUTING.md): development checks and documentation expectations
- [Release guide](docs/release-guide.md): human release and recovery runbook
- [Release automation](docs/release-automation.md): CI, publication gates, and artifact lineage
- [Roadmap](docs/roadmap.md): forward-looking themes and live work

## License

Licensed under either of

 * Apache License, Version 2.0
   ([LICENSE-APACHE](LICENSE-APACHE) or <https://www.apache.org/licenses/LICENSE-2.0>)
 * MIT license
   ([LICENSE-MIT](LICENSE-MIT) or <https://opensource.org/licenses/MIT>)

at your option.

## Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in the work by you, as defined in the Apache-2.0 license, shall be
dual licensed as above, without any additional terms or conditions.
