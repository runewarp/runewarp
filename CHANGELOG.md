# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Homebrew tap: `brew install runewarp/tap/runewarp` for macOS on Apple silicon and Linux x86-64/ARM64, with `--HEAD` to build `main`. See [Install](README.md#install). ([#408](https://github.com/runewarp/runewarp/pull/408))
- AUR packages `runewarp-bin` (prebuilt), `runewarp` (built from the release source), and `runewarp-git` (built from `main`). ([#409](https://github.com/runewarp/runewarp/pull/409), [#410](https://github.com/runewarp/runewarp/pull/410))
- ACME works with any CA that needs no External Account Binding: `acme.directory` selects the directory (Let's Encrypt production by default) and `acme.directory-ca-file` trusts a private one. `runewarp run --acme` and `runewarp relay --acme` enable ACME with defaults when the config has no `[acme]`. See [ACME](docs/configuration.md#acme-acme). ([#452](https://github.com/runewarp/runewarp/pull/452))
- `runewarp run --service [HOST[,HOST...]=]TARGET[,key=value...]` creates Services from the command line, repeatable, with `proxy-protocol`, `cert-file`, and `key-file` options; it replaces the config file's `[[service]]` list and logs that it did. A plain-HTTP app needs one command: `runewarp run --relays relay.example.com --acme --service app.example.com=tcp://127.0.0.1:8080`. See [Publish a plain-HTTP app](docs/usage.md#publish-a-plain-http-app). ([#453](https://github.com/runewarp/runewarp/pull/453))

### Changed

- `acme.email` is now optional for both the Relay and the Endpoint; without it the ACME account has no contact, and an empty `email = ""` is rejected. Changing `email` or `directory` registers a new account; the Relay now does this instead of refusing its existing ACME state. Endpoint Terminate-mode Services with their own `cert-file` and `key-file` now use them beside `[acme]`, while the rest use ACME, and `[acme]` that no Service uses logs a warning instead of failing validation. Endpoint ACME now trusts system roots for the ACME directory, like the Relay. ([#452](https://github.com/runewarp/runewarp/pull/452))
- **Breaking:** Tunnel connections and Managed sessions now require hybrid post-quantum key exchange: TLS 1.3 with X25519MLKEM768 only, with no classical fallback. 0.3 Endpoints and Relays can't connect to upgraded peers, and a Control server's TLS terminator must support TLS 1.3 with X25519MLKEM768. Upgrade the Control TLS terminator first, then Relays and Endpoints together; rolling back means downgrading both peers. A handshake that fails this way logs which peer must support it. Other TLS connections (Visitor termination, ACME, OTLP, Relay certificate checks) prefer X25519MLKEM768 and fall back to classical groups. Runewarp switched its TLS crypto provider from ring to aws-lc-rs and no longer reads a process-wide default provider installed by an embedding host. Identity keys and their `rwid_` values are unchanged. See [Crypto provider and key exchange](docs/security.md#crypto-provider-and-key-exchange) and [ADR 0016](docs/adr/0016-controlled-links-require-hybrid-key-exchange.md). ([#425](https://github.com/runewarp/runewarp/pull/425), [#426](https://github.com/runewarp/runewarp/pull/426))
- **Breaking:** `runewarp serve` is now `runewarp run`, and `--relay a --relay b` is now `--relays a,b`; repeating `--relays` is rejected, and replacing the file's `relays` logs an info line. ([#453](https://github.com/runewarp/runewarp/pull/453))
- **Breaking:** `[[service]] backend` is a target URL whose scheme sets the mode: `tcp://HOST:PORT` for Terminate mode, `tls://HOST:PORT` for TLS passthrough. Migrate `tls-mode = "terminate"` with `backend = "h:p"` to `backend = "tcp://h:p"`, and `backend = "h:p"` to `backend = "tls://h:p"`; old spellings fail with this hint. `quic://`, `udp://`, and `dtls://` are reserved, and `http://` and `https://` are rejected with a hint. ([#453](https://github.com/runewarp/runewarp/pull/453))

### Removed

- **Breaking:** `runewarp serve` and `--backend` (use `runewarp run` and `--service tls://X` for `--backend X`), and the `[[service]] tls-mode` key (use a `tcp://` or `tls://` backend). ([#453](https://github.com/runewarp/runewarp/pull/453))

## [0.3.0] - 2026-12-06

### Added

- Prebuilt release archives for macOS on Apple silicon (`aarch64-apple-darwin`) and Linux on x86-64 and ARM64 (`x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`), plus CLI-only `.deb` and `.rpm` Linux packages, all covered by `runewarp-<version>-sha256sums.txt` and SLSA build provenance attestations. See [Install](README.md#install). ([#385](https://github.com/runewarp/runewarp/pull/385), [#390](https://github.com/runewarp/runewarp/pull/390))
- First-party Nix flake (`flake.nix`) for macOS on Apple silicon, Linux x86-64, and Linux ARM64, supporting `nix run` and `nix profile install` directly from release tags. ([#389](https://github.com/runewarp/runewarp/pull/389))
- Managed mode for Relays and Endpoints: connect to a Control server over mutually authenticated HTTP/2 for live Tunnel authorization and Relay assignment updates, one-way Managed drain (`drain: true`), and same-address Relay replacement hints (`replacement_generation`) that let a validated candidate take over without a reconnect once joined. See the [Managed-session protocol](docs/managed.md). ([#165](https://github.com/runewarp/runewarp/pull/165), [#166](https://github.com/runewarp/runewarp/pull/166), [#184](https://github.com/runewarp/runewarp/pull/184), [#185](https://github.com/runewarp/runewarp/pull/185), [#187](https://github.com/runewarp/runewarp/pull/187), [#188](https://github.com/runewarp/runewarp/pull/188), [#189](https://github.com/runewarp/runewarp/pull/189), [#190](https://github.com/runewarp/runewarp/pull/190), [#192](https://github.com/runewarp/runewarp/pull/192), [#272](https://github.com/runewarp/runewarp/pull/272), [#274](https://github.com/runewarp/runewarp/pull/274), [#278](https://github.com/runewarp/runewarp/pull/278))
- Single-label wildcard Public hostnames (`*.parent.domain`) in `[[tunnel]]`, `[[service]]`, and Managed Relay input, with exact-hostname precedence. See [Wildcard Public hostnames](docs/configuration.md#wildcard-public-hostnames). ([#341](https://github.com/runewarp/runewarp/pull/341))
- Opt-in Relay HTTP-to-HTTPS redirect listener (`http-redirect-listeners`, `http-redirect-https-port`) returning `308 Permanent Redirect` for authorized Public hostnames, with per-Tunnel `http-redirect` control (default `true`). See [HTTP redirect listener](docs/protocol.md#http-redirect-listener). ([#342](https://github.com/runewarp/runewarp/pull/342), [#345](https://github.com/runewarp/runewarp/pull/345), [#346](https://github.com/runewarp/runewarp/pull/346))
- Strict trusted PROXY protocol v2 Visitor ingress (`visitor-proxy-protocol = "v2"`) and per-Service PROXY v2 emission to passthrough and Terminate-mode Local backends. ([#228](https://github.com/runewarp/runewarp/pull/228))
- Multiple Relay bind addresses (`visitor-listeners`, `tunnel-listeners`), opt-in TCP readiness probes (`readiness-bind-address`), graceful Endpoint placement withdrawal and shutdown (`graceful-shutdown-duration`), configurable Endpoint Visitor stream budgets (`max-visitor-streams`), and runtime Relay hostname overrides (`--hostname`, `RUNEWARP_RELAY_HOSTNAME`). ([#139](https://github.com/runewarp/runewarp/pull/139), [#145](https://github.com/runewarp/runewarp/pull/145), [#148](https://github.com/runewarp/runewarp/pull/148), [#266](https://github.com/runewarp/runewarp/pull/266), [#271](https://github.com/runewarp/runewarp/pull/271), [#281](https://github.com/runewarp/runewarp/pull/281))
- Opt-in observability for Relays and Endpoints: Prometheus/OpenMetrics metrics (`metrics-listeners`, see [Metrics](docs/metrics.md)), OTLP/HTTP trace export (`otlp-traces-endpoint`, `trace-sample-ratio`, see [Traces](docs/traces.md)), JSON runtime logs (`log-format = "json"`, `--log-format json`) with `trace_id`/`span_id` correlation, and Relay generation plus per-connection IDs in diagnostics. ([#291](https://github.com/runewarp/runewarp/pull/291), [#298](https://github.com/runewarp/runewarp/pull/298), [#299](https://github.com/runewarp/runewarp/pull/299), [#301](https://github.com/runewarp/runewarp/pull/301), [#302](https://github.com/runewarp/runewarp/pull/302), [#304](https://github.com/runewarp/runewarp/pull/304), [#308](https://github.com/runewarp/runewarp/pull/308), [#310](https://github.com/runewarp/runewarp/pull/310), [#377](https://github.com/runewarp/runewarp/pull/377))
- Durable Relay ACME certificate management with process-held exclusive ownership, atomic cache generations, and live certificate activation without restarting listeners. ([#283](https://github.com/runewarp/runewarp/pull/283))
- Standard top-level `--version` and `-V` flags. ([#136](https://github.com/runewarp/runewarp/pull/136))

### Changed

- **Breaking:** renamed roles from Server/Client to Relay/Endpoint across the CLI (`runewarp serve`, `runewarp relay`, `runewarp relay cert`, `runewarp identity {init,show,rotate}`), strict flat TOML configs (`$XDG_CONFIG_HOME/runewarp/config.toml` and `relay.toml`), flattened XDG data/state paths (`identity.key`, `relay-identity.key`, `relay.crt`/`relay.key`, shared `acme/` state), Managed wire endpoints and fields, Prometheus metrics, OpenTelemetry spans, and runtime logs. Follow the [v0.2 to v0.3 upgrade guide](docs/upgrading-v0.2-to-v0.3.md). ([#328](https://github.com/runewarp/runewarp/pull/328), [#329](https://github.com/runewarp/runewarp/pull/329), [#331](https://github.com/runewarp/runewarp/pull/331), [#333](https://github.com/runewarp/runewarp/pull/333), [#335](https://github.com/runewarp/runewarp/pull/335))
- **Breaking:** identities are now a single ECDSA P-256 PKCS#8 PEM private key file (`identity-key`, `--key`) with in-memory certificates, and Relays accept only ECDSA P-256 Endpoint identities. Identity fingerprints now require the `rwid_` prefix (`rwid_<64 lowercase hex>`) everywhere; bare hex is rejected. Existing v0.2 P-256 keys keep their digest when moved or referenced by `identity-key`; add the `rwid_` prefix to each configured fingerprint. See [Identity keys](docs/configuration.md#identity-keys), [Identity fingerprints](docs/configuration.md#identity-fingerprints), and the [upgrade guide](docs/upgrading-v0.2-to-v0.3.md#2-migrate-identity-keys). ([#162](https://github.com/runewarp/runewarp/pull/162), [#316](https://github.com/runewarp/runewarp/pull/316), [#379](https://github.com/runewarp/runewarp/pull/379))
- **Breaking:** switched Tunnel transport to HTTP/3 with WebTransport (`h3` ALPN) and updated the Managed-session protocol to UUIDv7 Relay generations, `runewarp-session-id` headers, and full state documents. Upgrade Control, Relays, and Endpoints together. ([#250](https://github.com/runewarp/runewarp/pull/250), [#264](https://github.com/runewarp/runewarp/pull/264), [#265](https://github.com/runewarp/runewarp/pull/265), [#272](https://github.com/runewarp/runewarp/pull/272), [#273](https://github.com/runewarp/runewarp/pull/273), [#278](https://github.com/runewarp/runewarp/pull/278), [#282](https://github.com/runewarp/runewarp/pull/282))
- **Breaking:** Relays no longer import legacy rustls-acme `cached_account_*` and `cached_cert_*` files and order a fresh certificate on first start. ([#336](https://github.com/runewarp/runewarp/pull/336))
- **Breaking for library embedders:** renamed exported Rust modules, types, traits, and config/Managed/identity APIs to Relay/Endpoint and v0.3 shapes. See [`docs/v0.3-symbol-rename-map.md`](docs/v0.3-symbol-rename-map.md). ([#250](https://github.com/runewarp/runewarp/pull/250), [#304](https://github.com/runewarp/runewarp/pull/304), [#312](https://github.com/runewarp/runewarp/pull/312), [#316](https://github.com/runewarp/runewarp/pull/316), [#325](https://github.com/runewarp/runewarp/pull/325), [#328](https://github.com/runewarp/runewarp/pull/328), [#331](https://github.com/runewarp/runewarp/pull/331), [#335](https://github.com/runewarp/runewarp/pull/335), [#336](https://github.com/runewarp/runewarp/pull/336), [#341](https://github.com/runewarp/runewarp/pull/341), [#345](https://github.com/runewarp/runewarp/pull/345), [#353](https://github.com/runewarp/runewarp/pull/353), [#379](https://github.com/runewarp/runewarp/pull/379))
- Relays and Endpoints now answer unauthorized or unmatched Public hostnames with a fatal TLS `unrecognized_name(112)` alert instead of a silent close. See [protocol](docs/protocol.md#unauthorized-public-hostname-alert). ([#314](https://github.com/runewarp/runewarp/pull/314), [#347](https://github.com/runewarp/runewarp/pull/347))
- Raised default Visitor concurrency budgets (16,384 on Endpoints, 65,536 active routed streams on Relays) with automatic Unix `RLIMIT_NOFILE` adjustment, and raised the Relay Visitor TCP listen backlog from 128 to 4,096. ([#266](https://github.com/runewarp/runewarp/pull/266), [#376](https://github.com/runewarp/runewarp/pull/376))
- Paused crates.io publishing while Runewarp depends on a pinned `h3` fork; install via GitHub Release assets, Nix, Docker, or `cargo install --git`. ([#248](https://github.com/runewarp/runewarp/pull/248))
- Rewrote the README and [operator guide](docs/usage.md) around an Endpoint-first Quickstart, Managed walkthrough, and updated [upgrade guide](docs/upgrading-v0.2-to-v0.3.md). ([#380](https://github.com/runewarp/runewarp/pull/380))

### Removed

- **Breaking:** removed Core's built-in Relay and Service CAs, `runewarp client public-cert`, `runewarp server cert {renew,rotate-ca}`, `runewarp client identity renew`, legacy `[server]`/`[client]`/`[control]` TOML tables, implicit default CA paths, and `RUNEWARP_SERVER_HOSTNAME`. See the [v0.2 to v0.3 upgrade guide](docs/upgrading-v0.2-to-v0.3.md). ([#162](https://github.com/runewarp/runewarp/pull/162), [#250](https://github.com/runewarp/runewarp/pull/250), [#328](https://github.com/runewarp/runewarp/pull/328))

### Fixed

- Promptly re-advertise replacement Visitor stream credit when a Visitor finishes or aborts at a full `max-visitor-streams` budget instead of stalling waiting Visitors until timeout. See [Saturation recovery](docs/protocol.md#saturation-recovery). ([#371](https://github.com/runewarp/runewarp/pull/371))
- Log Relay ACME certificate activation failures at `WARN` with stage and cause instead of failing silently. See [Relay certificates](docs/relay-certificates.md#drain-and-failure-recovery). ([#338](https://github.com/runewarp/runewarp/pull/338))
- Include the `RLIMIT_NOFILE` raise failure reason in the Unix startup warning when Visitor capacities are shrunk to fit available descriptors. See [File descriptor capacity](docs/configuration.md#file-descriptor-capacity). ([#358](https://github.com/runewarp/runewarp/pull/358))
- Fixed a least-active placement race, preserved response tails when the opposite proxy direction fails, unified Endpoint ACME/Terminate TLS ownership across reconnects, enforced one 60-second Managed first-snapshot deadline, aligned reconnect retry-delay logs, and resolved an amd64 stderr-lock stall. ([#140](https://github.com/runewarp/runewarp/pull/140), [#203](https://github.com/runewarp/runewarp/pull/203), [#229](https://github.com/runewarp/runewarp/pull/229), [#235](https://github.com/runewarp/runewarp/pull/235), [#250](https://github.com/runewarp/runewarp/pull/250), [#266](https://github.com/runewarp/runewarp/pull/266))

### Security

- Published release Docker images are now built from verified digests and signed with Cosign via GitHub Actions OIDC. See [Release signature identity](docs/release-automation.md#release-signature-identity). ([#352](https://github.com/runewarp/runewarp/pull/352))
- Hardened Tunnel HTTP/3 framing: capped decoded headers at 16 KiB and updated the pinned `runewarp/h3` fork to reject oversized buffered frames before reading their payload. See [Tunnel HTTP/3 boundary](docs/security.md#tunnel-http3-boundary). ([#263](https://github.com/runewarp/runewarp/pull/263), [#372](https://github.com/runewarp/runewarp/pull/372), [#378](https://github.com/runewarp/runewarp/pull/378))
- Bounded admission, concurrency, and setup deadlines across Relay Visitor intake, QUIC handshakes, ACME challenges, routed streams, and Managed sessions; ended both directions of a passthrough stream immediately on Tunnel failure; and capped Managed Endpoint address workers at 512. ([#206](https://github.com/runewarp/runewarp/pull/206), [#207](https://github.com/runewarp/runewarp/pull/207), [#208](https://github.com/runewarp/runewarp/pull/208), [#343](https://github.com/runewarp/runewarp/pull/343), [#350](https://github.com/runewarp/runewarp/pull/350))
- Endpoint ACME cache files now write with mode `0600` and startup warns on loose permissions for private keys and ACME state; rejected Managed input logs omit peer values, and binary panic reports omit panic messages. See [Private file permissions](docs/security.md#private-file-permissions) and [Panic reports](docs/security.md#panic-reports). ([#336](https://github.com/runewarp/runewarp/pull/336), [#353](https://github.com/runewarp/runewarp/pull/353), [#357](https://github.com/runewarp/runewarp/pull/357))
- Upgraded transitive Rust dependencies past RustSec advisories (`quinn-proto`, `quinn-udp`, `rustls`, `h2`, `tokio`, `rustix`, `event-listener`, `anyhow`) and replaced `rustls-pemfile` with `rustls-pki-types`. ([#204](https://github.com/runewarp/runewarp/pull/204), [#236](https://github.com/runewarp/runewarp/pull/236), [#248](https://github.com/runewarp/runewarp/pull/248), [#300](https://github.com/runewarp/runewarp/pull/300))

## [0.2.0] - 2026-06-30

### Added

- Added `server.tunnels[].client-identities` so one Tunnel can authorize multiple Client identities, while keeping `client-identity` as the single-value shorthand. (#128)
- Added same-Tunnel Client pools on one Server node, with least-active new-stream placement and round-robin tie-breaking across equal-load pool members. (#129)
- Added Client static fanout so one Client instance can connect to one or more Server addresses through `client.server-addresses` or repeated `--server-address` flags, while keeping the singular config shortcut for the common one-target case. (#127)

### Changed

- Renamed the public validated configuration API around `config` terminology, including `load_client_config`, `load_server_config`, `ClientConfigResolutionDefaults`, `ClientConnectConfig`, and `ServerBindConfig`. (#115)
- Hostname-bearing config and routed SNI values now normalize to lowercase and strip a trailing dot before duplicate detection and route lookup. (#116)
- Simplified Docker example preparation so it stages only the runtime material needed by the read-only Compose mounts, removing the old `source-data` directories while keeping Linux CI-safe permissions for the distroless `nonroot` containers. (#123)

### Security

- Removed remote socket addresses from Server tunnel lifecycle and forwarded-route logs, and reduced forwarded-route debug logging to the normalized public hostname plus stable key=value fields. (#129)

## [0.1.0] - 2026-05-29

### Added

- Public TLS passthrough ingress with Server-authoritative routing by explicit Public hostnames.
- Operator workflows for Server and Client setup, including Client identity management, Server certificates, manual Public hostname certificates, and ACME-backed trust paths.
- Core operator documentation for architecture, protocol, security boundaries, configuration, and an end-to-end Docker example.

### Security

- Pinned Client identity authentication, Server certificate validation, and explicit Public hostname authorization as the default trust boundary for public ingress.

[unreleased]: https://github.com/runewarp/runewarp/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/runewarp/runewarp/releases/tag/v0.3.0
[0.2.0]: https://github.com/runewarp/runewarp/releases/tag/v0.2.0
[0.1.0]: https://github.com/runewarp/runewarp/releases/tag/v0.1.0
