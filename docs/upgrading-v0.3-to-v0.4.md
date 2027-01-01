# Upgrading from v0.3 to v0.4

Runewarp v0.4 adds private TCP and UDP between Endpoints. The Tunnel and Managed contracts change even if you only serve Visitors. Upgrade Control, Relays and Endpoints together.

For existing public Services, move from `runewarp serve` to `runewarp run`, rename the hostname and TLS keys, and add `tcp://` to backend addresses. Relay grants now use `rw1` fingerprints. The [migration checklist](#migration-checklist) covers the CLI, configuration, identity and transport changes.

This is a hard break. There are no CLI aliases or config compatibility shims. Old commands, flags, keys, and `rwid_` identity values are rejected. Identity keys, default paths, and ACME state carry over unchanged; each identity's fingerprint keeps its key but changes form.

> [!IMPORTANT]
> v0.3 and v0.4 can't work together in any combination of Control, Relay and Endpoint. Upgrade all of them in one maintenance window, with v0.3 stopped first. Keep the v0.3 binaries and config files until v0.4 is verified, so you can roll the whole set back.

If you are still on v0.2, follow [Upgrading from v0.2 to v0.3](upgrading-v0.2-to-v0.3.md) first.

## Summary of breaking changes

### Post-quantum key exchange on controlled links

Tunnel connections (Endpoint to Relay) and Managed sessions (Relay or Endpoint to Control) accept only TLS 1.3 with the X25519MLKEM768 key exchange group, with no classical fallback. A v0.3 peer, or a Control TLS terminator without X25519MLKEM768, fails the handshake, and the log names which peer must support it.

- Control's TLS terminator can support X25519MLKEM768 ahead of time without affecting v0.3. Everything else changes together (see [Cut over and verify](#4-cut-over-and-verify)).
- Visitor TLS termination, ACME, OTLP export, and Relay certificate checks prefer X25519MLKEM768 but still fall back to classical groups, so Visitors and ACME CAs need no change.

See [Crypto provider and key exchange](security.md#crypto-provider-and-key-exchange) and [ADR 0016](adr/0016-controlled-links-require-hybrid-key-exchange.md).

### Tunnel and Managed contracts

Both contracts change in place under their `/v1/` paths. Each side now requires an exact marker and refuses the other version before any Visitor is placed or any input is applied. There is no compatibility mode, no negotiation and no downgrade.

- **Tunnel connections** use the WebTransport subprotocol `runewarp-tunnel.1` and join before they carry work. A v0.4 Relay answers an Endpoint without it with `400`. A v0.4 Endpoint closes its connection to a Relay that does not select it.
- **Managed sessions** carry `runewarp-contract: 2` on the events request and its response. Core fails the session without it and distinguishes confirmed contract incompatibility from ambiguous transport or server errors, with no fallback to marker `1`. Control must refuse a request without it.

See [ADR 0020](adr/0020-coordinated-v1-cutover-and-contract-markers.md) and [ADR 0022](adr/0022-managed-contract-marker-2.md).

### PROXY protocol keys

The PROXY v2 keys now say that they cover Visitor TCP only. Values and behaviour are unchanged:

| v0.3 | v0.4 |
| --- | --- |
| Relay `visitor-proxy-protocol` | `visitor-tcp-proxy-protocol` |
| Relay `visitor-proxy-trusted-networks` | `visitor-tcp-proxy-trusted-networks` |
| Service `proxy-protocol` | `visitor-tcp-proxy-protocol` |

The old keys fail as unknown. `RUNEWARP_RELAY_VISITOR_PROXY_PROTOCOL` and `RUNEWARP_RELAY_VISITOR_PROXY_TRUSTED_NETWORKS`, from v0.4 development builds, stop the Relay when set instead of being ignored.

### CLI commands and flags

| v0.3 | v0.4 | Notes |
| --- | --- | --- |
| `runewarp serve` | `runewarp run` | `serve` is an unknown subcommand |
| `serve --relay a --relay b` | `run --relays a,b` | One comma-separated value, like the `relays` key; repeating `--relays` is rejected |
| `serve --backend 127.0.0.1:8443` | `run --service '*=tcp://127.0.0.1:8443,name=default'` | `--service` is repeatable and replaces every `[[service]]` in `config.toml`, where `--backend` applied only when the file had none |
| `serve --control`, `--ca-file`, `--log-format` | `run --control`, `--ca-file`, `--log-format` | Unchanged apart from the subcommand |
| `identity {init,show,rotate} --key <PATH>` | `identity {init,show,rotate} --identity-key <PATH>` | Matches the `identity-key` key; `RUNEWARP_IDENTITY_KEY` also works |
| `relay --hostname`, `--control`, `--ca-file`, `--log-format` | Unchanged | |

### Services (`config.toml`)

Three `[[service]]` keys change:

| v0.3 `[[service]]` | v0.4 `[[service]]` |
| --- | --- |
| `hostnames = ["app.example.com"]` | `visitor-hostnames = ["app.example.com"]` |
| no `hostnames` (the Catch-all Service) | `visitor-hostnames = ["*"]` |
| `backend = "127.0.0.1:8443"` | `backend = "tcp://127.0.0.1:8443"` |
| `tls-mode = "passthrough"`, or no `tls-mode` | `visitor-tls = "passthrough"`, or no `visitor-tls` |
| `tls-mode = "terminate"` | `visitor-tls = "terminate"` |

So `tls-mode = X` with `backend = "HOST:PORT"` becomes `backend = "tcp://HOST:PORT"` with `visitor-tls = X` and a unique `name`. `hostnames` and `tls-mode` fail as unknown keys. Every Service, including the Catch-all Service (`visitor-hostnames = ["*"]`), Visitor-only Services, Peer-only Services, and dual-audience Services, now requires a unique `name` of 1 to 63 lowercase ASCII letters, digits or interior hyphens, independent of `allow-peers`. Missing names fail with their location and remedy (`set name = "<name>"` in `config.toml`, or `add ,name=<name>` in `--service` / `RUNEWARP_SERVICES`). The effective Service list is bounded at 256 entries, and an idle config with no Services or Forwards is valid with a warning. Every migrated Visitor Service needs `visitor-hostnames` and a `tcp://` target. A Service that also admits peers can add a `udp://` target. A peer-only Service omits `visitor-hostnames` and needs `allow-peers`. The Catch-all Service still passes TLS through only, and `"*"` must be its only entry. `--service` items, new in v0.4, take `HOST[,HOST...]=TARGET[,key=value...]`, with `'*=TARGET,name=NAME'` for the Catch-all (quote `*` in the shell) and `visitor-tls=terminate` as an option. Live `SIGHUP` reload of Services is unchanged.

On a Managed Endpoint, keep local `visitor-hostnames` to preserve existing routes. The new `managed-hostnames` option defaults to `false`. Replacing local hostnames with `managed-hostnames = true` removes those routes on [reload](configuration.md#endpoint-reload) and reports the opted-in Service name in the hosting session's `PUT /v1/endpoint/state` `services` inventory. The opt-in assigns no hostnames on its own, and a separate Catch-all can then receive that traffic only under local routing.

### Tunnels (`relay.toml`)

Two `[[tunnel]]` keys are renamed:

| v0.3 `[[tunnel]]` | v0.4 `[[tunnel]]` |
| --- | --- |
| `hostnames` | `visitor-hostnames` |
| `authorized-identities` | `allow-hosts` |

The old keys fail as unknown keys. Every Tunnel needs `allow-hosts`. Keep `visitor-hostnames` for public ingress. A peer-only Tunnel omits it, requires `allow-peers` and cannot set `http-redirect` or `visitor-networks`. Hosting keys remain unique across Tunnels. A caller key can appear on several Tunnels. Grants reload on `SIGHUP`. Visitor-facing `--tunnel` items and `RUNEWARP_RELAY_TUNNELS` keep their `HOST[,HOST...]=IDENTITY[,IDENTITY...]` shape: the hostnames are `visitor-hostnames` and the identities `allow-hosts`. `"*"` is rejected in both keys: `allow-hosts` must name each hosting identity, and `*` grants nothing on the Relay.

### Fully qualified Public hostnames

Public hostnames need at least two labels in `[[service]]` `visitor-hostnames` and `[[tunnel]]` `visitor-hostnames`, in `--service` and `--tunnel` items, and in Managed `tunnels[].visitor_hostnames`. v0.3 accepted single-label names such as `app`, which could never be real Public hostnames. Replace each with a fully qualified name like `app.example.com`. The error names the value and where it came from.

Relay addresses are not Public hostnames: Relay `hostname`, `relays`, and `control` still accept `localhost`.

### ACME

- `acme.email` is optional in both roles; without it the account has no contact. `email = ""` is rejected: omit the key instead.
- Endpoint ACME now trusts the system root store for the ACME directory, like the Relay, instead of roots bundled into the binary. A minimal host or image without a system CA bundle needs one, or `acme.directory-ca-file`.
- Changing `email` or `directory` registers a new ACME account. A v0.3 Relay refused to start when its ACME state held another contact; v0.4 registers a new account. After a `directory` change, the Relay keeps serving its certificate only while it still validates against system roots plus `directory-ca-file`, and the Endpoint orders new Service certificates at once.
- On the Endpoint, a Terminate-mode Service with its own `cert-file` and `key-file` uses them even when `[acme]` is set, and the rest use ACME. v0.3 rejected that mix. `[acme]` with no Service that needs it now logs a warning instead of failing.

Existing `[acme]` tables, including `email` and `state-dir`, keep working without edits, and ACME state carries over.

### Environment variables

v0.3 read one variable, `RUNEWARP_RELAY_HOSTNAME`. v0.4 reads one per key: `RUNEWARP_<KEY>` for `runewarp run` and `RUNEWARP_RELAY_<KEY>` for `runewarp relay`, plus `RUNEWARP_CONFIG` and `RUNEWARP_RELAY_CONFIG` for the config path. `runewarp identity` reads `RUNEWARP_IDENTITY_KEY` and `RUNEWARP_CONTROL`, and `runewarp relay cert` reads `RUNEWARP_RELAY_HOSTNAME`, `RUNEWARP_RELAY_CERT_FILE` and `RUNEWARP_RELAY_KEY_FILE`. Precedence is flag, environment, file, default.

- A leftover `RUNEWARP_*` variable in a service unit, container, or shell profile now overrides the config file. Startup logs which keys came from the environment, by name, and which file keys they override.
- A list from a flag or variable replaces the file's whole list rather than adding to it. That includes `RUNEWARP_SERVICES` and `RUNEWARP_RELAY_TUNNELS`, which replace every `[[service]]` or `[[tunnel]]`, so give them every Service or Tunnel you want.
- A misspelt or unknown `RUNEWARP_*` variable logs a warning with a suggestion and is otherwise ignored.
- `RUNEWARP_RELAY_HOSTNAME` keeps its meaning.

See [Flags and environment variables](configuration.md#flags-and-environment-variables).

### Identity fingerprints

Every [identity fingerprint](configuration.md#identity-fingerprints), Endpoint or Relay, is now `rw1` followed by 58 lowercase Bech32m characters (61 in all), such as `rw1faak775mpuxjhy0f9j99ma4yfcqjx3t83x4ummcpydzk0zdtehhsxsqd7a`, instead of `rwid_` and 64 hex characters. The value carries a checksum, so a typo fails instead of pinning the wrong key. The key and its SHA-256 digest don't change: nothing is rotated or re-enrolled. The values go in `allow-hosts` in `relay.toml` and `allow_hosts` in Managed input, which replace `authorized-identities` and `authorized_identities` (see [Tunnels](#tunnels-relaytoml) and [Managed mode](#managed-mode)).

- An `rwid_` value is rejected with the ordinary `rw1` error. There is no converter.
- Get each new value by running `runewarp identity show` with v0.4 on each Endpoint host (add `--identity-key <path>` for a key at another path). For an Endpoint you don't run, ask its operator for its `rw1` value.
- Replace every `rwid_` value in each Relay's `allow-hosts`, `--tunnel` items and `RUNEWARP_RELAY_TUNNELS`.
- A Control server must send `rw1` values in Relay input `allow_hosts` from the same rollout, or every v0.4 Relay rejects its input.

See [ADR 0018](adr/0018-identity-text-form-rw1-bech32m.md).

### Identity keys

Keys and default paths are unchanged. What changed is first start:

- `runewarp run`, and `runewarp relay` in Managed mode, create a missing key at its default path and log its fingerprint, where v0.3 exited with `identity-key file not found`. A key at an explicitly configured path is still never created.
- `runewarp identity init` is now optional. Run it only to get the fingerprint before the first start, for example so a Relay can authorize it.

> [!WARNING]
> If a host or container loses its data directory, such as a Docker volume that is not mounted, v0.4 starts with a new identity that your Relay or Control doesn't know, where v0.3 refused to start. Check that `$XDG_DATA_HOME/runewarp/identity.key` (or `relay-identity.key`) is in place before you start v0.4, or set `identity-key` explicitly so a missing file stays an error.

### Relay data directory

Every Relay now creates `$XDG_DATA_HOME/runewarp/relay-transport.key` (`~/.local/share/runewarp/relay-transport.key` by default) on first start, and refuses to start when it can't. Make the data directory writable, and persistent so restarts keep the file. A Relay container that mounted its data read-only, or that had no data mount under a user without a home directory, needs a writable one. Don't copy the file between Relays. See [Relay transport keys](security.md#relay-transport-keys).

### Managed mode

- Control's TLS terminator must support TLS 1.3 with X25519MLKEM768 before any Relay or Endpoint is upgraded.
- Control must check and send `runewarp-contract: 2` (see [Tunnel and Managed contracts](#tunnel-and-managed-contracts)), so one events endpoint cannot serve incompatible versions.
- Control must require and validate one canonical lowercase hyphenated UUIDv7 `runewarp-relay-generation` header on `GET /v1/relay/events` before allocating a session or sending authorization, rejecting missing or invalid values with `400` and conflicting generation identities with `409`. Same-key reconnects apply fresh input and send a fresh full state PUT even when the snapshot `revision` text repeats, while superseded session reports receive `409`.
- Running Managed Relays and Endpoints pin their startup SPKI identity fingerprint and refuse a changed key on reload or live reconnect with an actionable restart requirement (opening no new Managed stream or Tunnel dial under the changed identity). Same-SPKI certificate regeneration and Control or Relay CA (`ca-file`) updates continue to succeed without restart. Replacing an identity key in Managed mode requires restarting the process, which then waits for fresh Control input before serving or dialing traffic; Static mode behavior is unchanged.
- In `/v1/` Relay input, rename `tunnels[].authorized_identities` to `tunnels[].allow_hosts` for every Tunnel and `tunnels[].hostnames` to `tunnels[].visitor_hostnames` for Visitor ingress. Only a Tunnel with `allow_peers` can omit `visitor_hostnames`. Core skips the old names as unknown fields. The [limits](managed.md#input-and-reporting-limits) on hostnames and hosting identities are unchanged. Log labels use `visitor-hostnames-total`, `visitor-hostnames-per-tunnel`, `allow-hosts-total` and `allow-hosts-per-tunnel`.
- The Endpoint's state document changes shape. Each Relay address in `relays` now holds an object with `joined`, `visitor` and `peer` arrays instead of one array (see [Managed state documents](managed.md#managed-state-documents)).
- In Relay state, `tunnels` counts hosting members only. `visitors` counts TCP Visitors and both legs of each committed Endpoint link. Wait for `draining: true` and `visitors: 0` before treating a Relay as drained.
- Both Endpoint roles require [`routing`](managed.md#endpoint-input). Send `{"policy":"local"}` for existing local routing. Assignment-only routing requires a matching assignment, an opted-in Service and a TLS backend for `supplied` passthrough. Stop intermediate pre-release builds that ignore this field before publishing assignment-only input.
- Endpoint input may carry `peers`, a directory of peer names. Control keeps several sessions under one identity apart by session ID, because each `runewarp connect` opens its own.
- Relay input `visitor_hostnames` entries must be fully qualified. A single-label entry makes the input `Rejected`, and the Relay keeps its prior authorization.
- Relay input `allow_hosts` entries must be `rw1` values. An `rwid_` entry makes the input `Rejected`. See [Identity fingerprints](#identity-fingerprints).
- The `/v1` paths are unchanged. The [fixtures](../tests/fixtures/v1-managed/) cover every document. See [`managed.md`](managed.md).

### Library embedders

Runewarp switched its TLS crypto provider from ring to aws-lc-rs, passes it explicitly to every rustls and Quinn configuration, and no longer reads a process-wide default provider installed by the embedding host. The config resolution API changed with the CLI (for example, `EndpointRuntimeArgs` carries flags, environment, and Services). The Rust API is not stable before 1.0: rebuild against v0.4 and follow the compiler, using the [CHANGELOG](../CHANGELOG.md) for the behaviour behind each change.

## Step-by-step upgrade procedure

### 1. Back up

Keep the v0.3 binary (or image tag `runewarp/runewarp:0.3`). Stop Runewarp on the host, then copy its config files. These commands use the default paths; also copy any config file you pass with `-c` (such as `/etc/runewarp/config.toml`):

```bash
cp -a "${XDG_CONFIG_HOME:-$HOME/.config}/runewarp" "${XDG_CONFIG_HOME:-$HOME/.config}/runewarp.v0.3.bak"
```

Data and state need no migration. Back up the ACME state directory too, still with Runewarp stopped, since v0.4 may register a new ACME account there that a v0.3 Relay would refuse on rollback. Copy your `acme.state-dir` instead if you set one:

```bash
cp -a "${XDG_STATE_HOME:-$HOME/.local/state}/runewarp" "${XDG_STATE_HOME:-$HOME/.local/state}/runewarp.v0.3.bak"
```

### 2. Rewrite `config.toml` and `relay.toml`

On each Endpoint host, rewrite every `[[service]]` in `config.toml` (see [Services](#services-configtoml)).

**v0.3 `config.toml`:**

```toml
relays = ["relay.example.com"]

[acme]
email = "admin@example.com"

[[service]]
hostnames = ["app.example.com"]
backend = "127.0.0.1:8443"

[[service]]
hostnames = ["grafana.example.com"]
backend = "127.0.0.1:3000"
tls-mode = "terminate"
```

**v0.4 `config.toml`:**

```toml
relays = ["relay.example.com"]

[acme]
email = "admin@example.com"  # optional in v0.4

[[service]]
name = "app"
visitor-hostnames = ["app.example.com"]
backend = "tcp://127.0.0.1:8443"

[[service]]
name = "grafana"
visitor-hostnames = ["grafana.example.com"]
backend = "tcp://127.0.0.1:3000"
visitor-tls = "terminate"
```

Check that every `visitor-hostnames` entry in `config.toml`, except the Catch-all `"*"`, and every `visitor-hostnames` entry in `relay.toml` has at least two labels.

On each Relay host, rename `hostnames` to `visitor-hostnames` and `authorized-identities` to `allow-hosts` in every `[[tunnel]]`, and replace each `rwid_` value with the Endpoint's `rw1` value from `runewarp identity show` (see [Identity fingerprints](#identity-fingerprints)):

```toml
# v0.3 relay.toml
[[tunnel]]
hostnames = ["app.example.com"]
authorized-identities = ["rwid_4f7b6f7a9b0f0d2b91e92c8a5df6a44e0123456789abcdef0123456789abcdef"]

# v0.4 relay.toml
[[tunnel]]
visitor-hostnames = ["app.example.com"]
allow-hosts = ["rw1faak775mpuxjhy0f9j99ma4yfcqjx3t83x4ummcpydzk0zdtehhsxsqd7a"]
```

### 3. Update commands, units, and containers

Replace `serve` with `run`, `--relay` with `--relays`, `--backend X` with `--service '*=tcp://X,name=default'`, and `identity --key` with `identity --identity-key`.

**v0.3 command line:**

```bash
runewarp serve --relay relay-a.example.com --relay relay-b.example.com --backend 127.0.0.1:8443
runewarp identity show --key /etc/runewarp/identity.key
```

**v0.4 command line:**

```bash
runewarp run --relays relay-a.example.com,relay-b.example.com --service '*=tcp://127.0.0.1:8443,name=default'
runewarp identity show --identity-key /etc/runewarp/identity.key
```

**systemd unit, v0.3 then v0.4:**

```ini
ExecStart=/usr/bin/runewarp serve -c /etc/runewarp/config.toml
```

```ini
ExecStart=/usr/bin/runewarp run -c /etc/runewarp/config.toml
```

Run `systemctl daemon-reload` after editing the unit. Remove any `RUNEWARP_*` `Environment=` lines you don't mean to apply.

**Docker:** change the image tag and the command. A v0.3 container that mounts `config.toml` works with `run` once that file is rewritten as in [step 2](#2-rewrite-configtoml-and-relaytoml):

```bash
# v0.3
docker run -d --user "$(id -u):$(id -g)" --network host \
  -e XDG_CONFIG_HOME=/config -e XDG_DATA_HOME=/data -e XDG_STATE_HOME=/state \
  -v ~/.config/runewarp:/config/runewarp \
  -v ~/.local/share/runewarp:/data/runewarp \
  -v ~/.local/state/runewarp:/state/runewarp \
  runewarp/runewarp:0.3 serve

# v0.4
docker run -d --user "$(id -u):$(id -g)" --network host \
  -e XDG_CONFIG_HOME=/config -e XDG_DATA_HOME=/data -e XDG_STATE_HOME=/state \
  -v ~/.config/runewarp:/config/runewarp \
  -v ~/.local/share/runewarp:/data/runewarp \
  -v ~/.local/state/runewarp:/state/runewarp \
  runewarp/runewarp:0.4 run
```

Optionally drop the config mount and configure the container from the environment alone. This Compose service matches the v0.4 `config.toml` above:

```yaml
services:
  endpoint:
    image: runewarp/runewarp:0.4
    command: ["run"]
    restart: unless-stopped
    network_mode: host
    user: "1000:1000" # your `id -u`:`id -g`
    environment:
      XDG_DATA_HOME: /data
      XDG_STATE_HOME: /state
      RUNEWARP_RELAYS: relay.example.com
      RUNEWARP_ACME_EMAIL: admin@example.com
      RUNEWARP_SERVICES: |
        app.example.com=tcp://127.0.0.1:8443,name=app
        grafana.example.com=tcp://127.0.0.1:3000,name=grafana,visitor-tls=terminate
    volumes:
      - ~/.local/share/runewarp:/data/runewarp # identity key
      - ~/.local/state/runewarp:/state/runewarp # ACME account and certificates
```

`RUNEWARP_ACME_EMAIL` also enables `[acme]`; use `RUNEWARP_ACME: "true"` for an account without a contact. Keep the data volume mounted: without it, `run` creates a new identity (see [Identity keys](#identity-keys)). See [Run in Docker](usage.md#run-in-docker).

### 4. Cut over and verify

1. Stop every v0.3 Relay and Endpoint in the set. Check that none is left, including one that has lost its connection to Control: a v0.3 Relay that is still running keeps serving the last policy it got, and nothing you publish from v0.4 Control reaches it. If you can't reach a host, block its traffic.
2. In Managed mode, review the hostnames, identities and caller grants Control will publish, then upgrade Control.
3. Install v0.4 on all of them and start the Relays, then the Endpoints.
4. Check the Endpoint's startup log: one `endpoint Service: <hostnames> -> tcp://<addr> (<passthrough|terminate>)` line per Visitor-facing Service (or `endpoint Service: Catch-all -> tcp://<addr> (passthrough)`), with the TLS mode you meant, and an `endpoint config: from environment: ...` line only if you meant to set variables.
5. Wait for `endpoint ready: relay-address=<addr>` (Static) or `endpoint assignment convergence: status=converged` (Managed).
6. In Managed mode, check in Control that every Relay and Endpoint has a fresh session and reports the revision you published, and that each Tunnel you expect to serve has a joined host for the intended role. Check `visitor` for public ingress and `peer` for private links. A caller-only `joined` report proves neither. A `Rejected` snapshot means the participant still runs its earlier policy, so it never counts as a revocation.
7. Send a request to each Public hostname, such as `curl https://app.example.com/`. If you enabled private access, test it separately from an authorized caller using [Reach a peer](usage.md#reach-a-peer).

## Migration checklist

- [ ] Control's TLS terminator supports TLS 1.3 with X25519MLKEM768 (Managed mode)
- [ ] Control, Relays and Endpoints are upgraded together, with no v0.3 process left running
- [ ] Control requires and sends `runewarp-contract: 2`, validates `runewarp-relay-generation` on `/v1/relay/events` before session allocation, and reads the new Endpoint state document (Managed mode)
- [ ] `visitor-proxy-protocol`, `visitor-proxy-trusted-networks` and Service `proxy-protocol` have their new names
- [ ] `runewarp serve` replaced with `runewarp run` in units, scripts, and containers
- [ ] `--relay` replaced with one `--relays a,b`, and `--backend X` with `--service '*=tcp://X,name=default'`
- [ ] `identity ... --key` replaced with `--identity-key`
- [ ] Each Service (including Catch-all and Visitor-only Services) has a unique `name` of 1 to 63 lowercase ASCII letters, digits or interior hyphens, independent of `allow-peers`
- [ ] Each migrated Visitor Service has `visitor-hostnames` (`["*"]` for the Catch-all), a `tcp://` target and `visitor-tls` in place of `tls-mode`
- [ ] Every Tunnel has `allow-hosts` and at least one of `visitor-hostnames` and `allow-peers`. Control sends the corresponding `allow_hosts`, `visitor_hostnames` and `allow_peers` fields in Managed mode
- [ ] Every Public hostname, in files, flags, variables, and Control's Relay input, has at least two labels (the Catch-all `"*"` is not a Public hostname)
- [ ] Every `rwid_` identity, in `relay.toml`, `--tunnel` items, `RUNEWARP_RELAY_TUNNELS`, and Control's Relay input, is replaced with its `rw1` value from `runewarp identity show`
- [ ] No `email = ""` in `[acme]`; the host has a system CA bundle for Endpoint ACME
- [ ] No unintended `RUNEWARP_*` variables in the environment
- [ ] Identity key files are present at their paths, or mounted into containers
- [ ] Each Relay has its own writable, persistent data directory
- [ ] Docker images moved from `runewarp/runewarp:0.3` to `runewarp/runewarp:0.4`

## What's new and optional

None of these need changes to a working v0.3 setup:

- **Private TCP and UDP between Endpoints:** `allow-peers` on Relay Tunnels and Services, `[peers]`, `[[forward]]` and `runewarp connect`. Nothing is open until both the Relay and the Service list a caller. See [Reach a peer](usage.md#reach-a-peer).
- **`--service` and `--tunnel`:** create Services and Tunnels on the command line, with `RUNEWARP_SERVICES` and `RUNEWARP_RELAY_TUNNELS` as their variables. `runewarp run` and `runewarp relay` can start without a config file. See [Services from flags](usage.md#services-from-flags) and [Tunnels from flags](usage.md#tunnels-from-flags).
- **A flag and variable for every key**, such as `--acme-state-dir` and `RUNEWARP_RELAY_VISITOR_LISTENERS`. See the [key reference](configuration.md#key-reference).
- **`--acme` and `--no-acme`** switch `[acme]` without editing the file.
- **Any ACME CA without External Account Binding** that supports TLS-ALPN-01 (the Relay also needs certificates valid for more than 24 hours): `acme.directory` (Let's Encrypt staging, step-ca, Pebble) and `acme.directory-ca-file` for a private directory. See [ACME](configuration.md#acme-acme).
- **Mixed Service certificates:** per-Service files beside Endpoint ACME.
- **Startup logs** show each Service's shape and which keys came from the environment.
- **Homebrew and AUR packages:** see [Install](../README.md#install).

## Rollback

Roll back the whole set: Control, Relays and Endpoints. v0.3 has no private access, so Forwards and `runewarp connect` stop working.

1. Stop every v0.4 `runewarp relay`, `runewarp run` and `runewarp connect` process. `SIGTERM` lets Visitors finish first.
2. Check that the v0.3 policy you are about to restore is still what you want. It brings back every hostname and identity it lists, including any you revoked since the upgrade.
3. Restore your v0.3 config files (and, if needed, state) from the `runewarp.v0.3.bak` copies, and the v0.3 units, scripts, and image tags.
4. In Managed mode, restore the v0.3 Control and make sure its TLS terminator still accepts classical key exchange groups; v0.3 peers can't connect to one that allows only X25519MLKEM768.
5. In Managed mode, make sure Control sends v0.3 Relays `hostnames` and `authorized_identities` with `rwid_` values again; a v0.3 Relay skips `visitor_hostnames` and `allow_hosts`, rejects `rw1` values, and keeps its prior authorization.
6. Start the v0.3 binary with `runewarp relay`, then `runewarp serve`, and check readiness and each Public hostname before you admit traffic again.

v0.3 reads the same identity keys but accepts only `rwid_` values, which your backed-up `relay.toml` holds. If v0.4 registered a new ACME account, for example because you removed or changed `email`, restore the backed-up state directory before starting a v0.3 Relay.
