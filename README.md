<div align="center">
  <h1>
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="assets/runewarp-horizontal-on-dark.svg">
      <img src="assets/runewarp-horizontal-on-light.svg" alt="Runewarp" width="320">
    </picture>
  </h1>
  <p><strong>Secure tunnels for public and private services.</strong></p>
</div>

Runewarp is an open-source tunneling tool. Publish services that use TLS over TCP, or give selected machines private access to TCP and UDP services across networks.

One binary runs both roles. An **Endpoint** on your machine connects out to a **Relay** you can host yourself. The Endpoint works behind NAT without port forwarding or a public IP.

[Install](#install) · [Publish a web app](#publish-a-web-app) · [Reach a private SSH server](#reach-a-private-ssh-server) · [Operator guide](docs/usage.md)

> [!NOTE]
> These quickstarts use `main` (v0.4 development). The latest release, [v0.3.0](https://github.com/runewarp/runewarp/blob/v0.3.0/README.md#quickstart), supports public ingress only and uses a different CLI.

## Use cases

- Publish a website from behind CGNAT. Visitors only need a browser.
- Publish an MQTT broker and a website through one Relay using separate hostnames.
- SSH into your home server without exposing port 22 to the internet.
- Connect an app to a database at another provider through a local TCP port.
- Let friends reach a private game server over UDP from machines you approve.

## Security and privacy

**Public access.** Clients must start with a TLS handshake that includes the hostname (SNI). TLS ends at your application by default. The [Endpoint can terminate TLS](docs/usage.md#terminate-tls-on-the-endpoint) for a plaintext TCP backend. Your application handles authentication.

**Private access.** The Relay checks the caller's Endpoint key. The host checks it independently against the Service's allowlist. The Relay can't add keys to that list.

**Relay visibility.** The Relay sees public hostnames, IP addresses, Endpoint identities, timing and traffic volume. Application data stays encrypted through the Relay. Private links also encrypt the Service name.

See [Security](docs/security.md) for key management, [hybrid post-quantum key exchange](docs/security.md#crypto-provider-and-key-exchange) and trust boundaries.

## How it works

![A browser reaches a web app and a laptop reaches SSH through the same Relay and home Endpoint.](assets/architecture.svg)

Both Endpoints dial out to the Relay over QUIC. The arrows show requests. Both paths share the home server's connection.

- For **HTTPS**, the Relay routes by hostname. Here the home Endpoint terminates TLS and forwards HTTP to port 8080.
- For **`home/ssh`**, the laptop resolves `home` to a pinned key. The Relay pairs the Endpoints, and the host authorizes `ssh` before connecting to port 22.

In **Static mode** you configure both roles. In [Managed mode](docs/usage.md#managed-mode-connect-to-a-control) a Control server assigns Relays and supplies routing rules. You still choose which services to offer.

## Install

For the [quickstarts](#quickstart), install the same build of `main` on each machine with a Rust toolchain.

```bash
cargo install --git https://github.com/runewarp/runewarp --branch main --locked
runewarp --version
```

Check that commit IDs match. To pin a build, replace `--branch main` with `--rev <full-commit-sha>`. Homebrew users on Apple silicon or Linux x86-64/ARM64 can use `brew install --HEAD runewarp/tap/runewarp`.

**Upgrading?** v0.3 and v0.4 can't communicate. [Upgrade](docs/upgrading-v0.3-to-v0.4.md) Control, Relays and Endpoints together. From v0.2, [migrate your identity first](docs/upgrading-v0.2-to-v0.3.md).

<details>
<summary>Install v0.3.0 for public ingress (Homebrew, Arch, Debian, RPM, Nix, npm, Docker or source)</summary>

Use the [v0.3.0 instructions](https://github.com/runewarp/runewarp/blob/v0.3.0/README.md) with these packages. Check the installed version with `runewarp --version`.

**Homebrew** on macOS with Apple silicon or Linux x86-64/ARM64

```bash
brew install runewarp/tap/runewarp
```

**Arch Linux** via the AUR. `runewarp-bin` installs the binary, `runewarp` builds the release from source and `runewarp-git` tracks `main`.

```bash
yay -S runewarp-bin
```

**Debian and Ubuntu** (substitute `arm64` on ARM64)

```bash
curl -LO https://github.com/runewarp/runewarp/releases/download/v0.3.0/runewarp_0.3.0_amd64.deb
sudo apt install ./runewarp_0.3.0_amd64.deb
```

**Fedora, RHEL and Rocky Linux** (substitute `aarch64` on ARM64)

```bash
sudo dnf install https://github.com/runewarp/runewarp/releases/download/v0.3.0/runewarp-0.3.0-1.x86_64.rpm
```

**Nix** on macOS with Apple silicon or Linux x86-64/ARM64

```bash
nix profile install github:runewarp/runewarp/v0.3.0
```

**npm** on macOS with Apple silicon or Linux x86-64/ARM64. The current `0.3.0` package on npm was published manually without CI provenance; automated CI releases with npm provenance start at `0.4.0` and run on both glibc and musl Linux distributions (ARMv7 stays archive-only). Install globally rather than running through `npx` for long-running services because the outer `npx` process may not forward termination or reload signals.

```bash
npm install -g runewarp
```

**Docker**

```bash
docker pull runewarp/runewarp:0.3
docker run --rm runewarp/runewarp:0.3 --version
```

**From source** with a Rust toolchain. Publishing to crates.io is paused, so `cargo install runewarp` still installs v0.2.

```bash
cargo install --git https://github.com/runewarp/runewarp --tag v0.3.0 --locked
```

</details>

<details>
<summary>Release archives, platform requirements and verification</summary>

Download the archive for your platform and the SHA-256 manifest from the [v0.3.0 release](https://github.com/runewarp/runewarp/releases/tag/v0.3.0). Verify the download, unpack it and put the `runewarp` binary on your `PATH`.

| Archive target | Requirements |
| --- | --- |
| `aarch64-apple-darwin` | Apple silicon, macOS 11 or later |
| `x86_64-unknown-linux-gnu` | Linux x86-64, glibc 2.31 or later |
| `aarch64-unknown-linux-gnu` | Linux ARM64, glibc 2.31 or later |

For example, check the Linux x86-64 archive against the manifest and verify its build provenance. Substitute your filename for other archives or Linux packages.

```bash
sha256sum --ignore-missing -c runewarp-0.3.0-sha256sums.txt
gh attestation verify runewarp-0.3.0-x86_64-unknown-linux-gnu.tar.gz --repo runewarp/runewarp
```

- The Linux packages have the same glibc requirement as the archives. Use Docker on Alpine for v0.3.0.
- The v0.4 build also supports static musl archives for x86-64 and ARM64, and an ARMv7 archive for 32-bit Raspberry Pi OS on a Pi 2 or later. These targets are archive-only. ARMv6 boards such as the original Pi Zero aren't supported.
- The macOS binary is ad hoc signed and lacks notarization. If Gatekeeper quarantines a browser download, verify the archive before clearing the attribute with `xattr -d com.apple.quarantine runewarp`.

</details>

## Quickstart

Choose either example on a fresh setup. Each starts its own Static Relay. For a local demo without public DNS, see [Docker](examples/docker/README.md).

- Point `relay.example.com` at a public Linux host. [Allow the Relay to bind and receive TCP and UDP on port 443](docs/usage.md#1-prepare-dns-and-the-network).
- Allow outbound UDP to the Relay from each Endpoint. Keep each process running in its own terminal.
- Substitute your domains. `--acme` accepts Let's Encrypt's terms and publishes issued hostnames in Certificate Transparency logs.

### Publish a web app

Run an HTTP app on `127.0.0.1:8080`. Create a CNAME from `app.example.com` to `relay.example.com`.

**App host.** Create an identity or use `runewarp identity show` for an existing key.

```bash
runewarp identity init
```

**Relay.** Replace `rw1...` with the app host's full fingerprint.

```bash
runewarp relay --hostname relay.example.com --acme \
  --tunnel 'app.example.com=rw1...'
```

**App host.** Start the Endpoint as the same user.

```bash
runewarp run --relays relay.example.com --acme \
  --service app.example.com=tcp://127.0.0.1:8080,name=app,visitor-tls=terminate
```

After `endpoint acme certificate issued` or `endpoint acme cached certificate ready`, check for your app's response.

```bash
curl https://app.example.com/
```

For TLS passthrough to a web server, MQTT broker or other TLS service, omit `--acme` on the Endpoint, remove `,visitor-tls=terminate` and use the service's TLS port.

### Reach a private SSH server

The home server runs SSH on `127.0.0.1:22`. Only the Relay needs a DNS name.

**Home server and laptop.** Run this on each machine. Exchange the full `rw1` fingerprints over a trusted channel and substitute them for `HOME_KEY` and `LAPTOP_KEY`.

```bash
runewarp identity init
```

**Relay.** Admit the laptop to the home server's Tunnel.

```bash
runewarp relay --hostname relay.example.com --acme \
  --tunnel 'HOME_KEY,allow-peers=LAPTOP_KEY'
```

**Home server.** Allow the laptop to reach SSH.

```bash
runewarp run --relays relay.example.com --peer laptop=LAPTOP_KEY \
  --service tcp://127.0.0.1:22,name=ssh,allow-peers=laptop
```

**Laptop.** Substitute your SSH username for `me`. Verify the host key and sign in as usual.

```bash
ssh -o ProxyCommand='runewarp connect --relays relay.example.com --peer home=HOME_KEY home/ssh' me@home
```

See [Reach a peer](docs/usage.md#reach-a-peer) for persistent ports, UDP and [path size limits](docs/usage.md#path-sizes).

## Choosing the right tool

Choose Runewarp to publish TLS services on your domain or give specific machines access to individual services through a Relay you control.

- [zrok](https://github.com/openziti/zrok) can share directories directly as well as services. Runewarp forwards traffic to an existing server.
- [Pangolin Community Edition](https://github.com/fosrl/pangolin) manages access by user and role. Runewarp grants private access by Endpoint key.
- [NetBird](https://github.com/netbirdio/netbird) gives machines private IPs on a WireGuard mesh. Runewarp connects named services without joining a mesh.

## Documentation

- **Operate Runewarp** · [Operator guide](docs/usage.md) · [Configuration](docs/configuration.md) · [Relay certificates](docs/relay-certificates.md) · [Service managers](docs/service-manager.md) · [Docker](docs/usage.md#run-in-docker)
- **Configure with TOML** · [Static Endpoint](examples/static-endpoint.toml) · [Static Relay](examples/static-relay.toml) · [Managed Endpoint](examples/managed-endpoint.toml) · [Managed Relay](examples/managed-relay.toml)
- **Troubleshoot** · [Logs](docs/usage.md#runtime-logs) · [Metrics](docs/metrics.md) · [Traces](docs/traces.md) · [Common problems](docs/usage.md#troubleshooting)
- **Understand the design** · [Architecture](docs/architecture.md) · [Security](docs/security.md) · [Glossary](GLOSSARY.md) · [Decisions](docs/adr/)
- **Implement the protocols** · [Tunnel](docs/protocol.md) · [Managed sessions](docs/managed.md) · [SSE](docs/sse.md)
- **Contribute** · [Contributing](CONTRIBUTING.md) · [Roadmap](docs/roadmap.md) · [Release guide](docs/release-guide.md) · [Release automation](docs/release-automation.md)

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
