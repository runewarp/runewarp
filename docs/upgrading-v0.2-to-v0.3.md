# Upgrading from v0.2 to v0.3

> [!NOTE]
> This guide describes the v0.3 CLI and config. v0.4 changed them again: `runewarp serve` is now `runewarp run`, and `tls-mode` gave way to `tcp://` backends with `visitor-tls`. Once on v0.3, continue with [Upgrading from v0.3 to v0.4](upgrading-v0.3-to-v0.4.md).

Runewarp v0.3 renames **Server** to **Relay** and **Client** to **Endpoint**, splits configuration into two flat files (`config.toml` for the Endpoint and `relay.toml` for the Relay), removes the built-in certificate authorities, and flattens default XDG paths so data and state files sit directly under `runewarp/`.

This is a hard break. There are no CLI aliases, config compatibility shims, or automatic file migrations. Old subcommands, `[server]`/`[client]`/`[control]` tables, old key names, and `RUNEWARP_SERVER_HOSTNAME` are rejected or ignored.

> [!IMPORTANT]
> Keep your v0.2 binary, v0.2 `config.toml`, and v0.2 data and state directories intact until v0.3 is verified. Do not overwrite or delete them in place if you need a clean rollback.

## Summary of breaking changes

### CLI commands

| v0.2 command | v0.3 command | Notes |
| --- | --- | --- |
| `runewarp client` | `runewarp serve` | Starts the Endpoint runtime |
| `runewarp client identity init` | `runewarp identity init` | Writes `$XDG_DATA_HOME/runewarp/identity.key` (`0600`) |
| `runewarp client identity show` | `runewarp identity show` | Prints the Endpoint identity fingerprint as `rwid_` and 64 lowercase hex characters |
| `runewarp client identity rotate` | `runewarp identity rotate` | Replaces the Endpoint identity key atomically and prints the new fingerprint |
| `runewarp client public-cert {init,renew,rotate-ca}` | Removed | Core no longer runs a Service CA; each Terminate-mode `[[service]]` uses `[acme]` or its own `cert-file` and `key-file` |
| `runewarp server` | `runewarp relay` | Starts the Relay runtime |
| `runewarp server cert init` | `runewarp relay cert` | Writes a self-signed Relay certificate (`relay.crt`) and key (`relay.key`) with no expiry |
| `runewarp server cert {renew,rotate-ca}` | Removed | Core no longer runs a Relay CA; delete both files and rerun `runewarp relay cert` to rotate |

`runewarp client identity renew` was already removed before v0.3 because identities are pinned ECDSA P-256 public keys and never expire.

### CLI flags and environment variable

| v0.2 flag or env var | v0.3 flag or env var | Notes |
| --- | --- | --- |
| `server` / `client` `-c`, `--config <PATH>` | `runewarp -c`, `--config <PATH>` | Global across all subcommands; overrides `config.toml` (`serve`, `identity`) or `relay.toml` (`relay`, `relay cert`) |
| `client --server-address <ADDR>` | `serve --relay <HOSTNAME[:PORT]>` | Repeatable; replaces root `relays` in Static mode |
| `client --backend-address <ADDR>` | `serve --backend <ADDRESS>` | Supplies a sole Catch-all Service only when `config.toml` has no `[[service]]` blocks |
| `client --control-address <ADDR>` | `serve --control <HOSTNAME[:PORT]>` | Replaces root `control` and enables Managed mode |
| (none) | `serve --ca-file <PATH>` | Overrides root `ca-file`; selects Exclusive CA trust for all Runewarp TLS peers (Relays and Control) |
| `client --log-format <FMT>` | `serve --log-format <text\|json>` | Replaces root `log-format` |
| `client identity {init,show,rotate} --dir <DIR>` | `identity {init,show,rotate} --key <PATH>` | Single private key file rather than a three-file directory |
| `server --hostname <HOST>` | `relay --hostname <HOSTNAME>` | Overrides `RUNEWARP_RELAY_HOSTNAME` and root `hostname` |
| `server --control-address <ADDR>` | `relay --control <HOSTNAME[:PORT]>` | Replaces root `control` and enables Managed mode |
| (none) | `relay --ca-file <PATH>` | Overrides root `ca-file`; selects Exclusive CA trust for Control |
| `server --log-format <FMT>` | `relay --log-format <text\|json>` | Replaces root `log-format` |
| `server cert init --dir <DIR> --hostname <HOST>` | `relay cert --cert-file <PATH> --key-file <PATH> --hostname <HOST>` | Writes one self-signed leaf certificate and key; refuses to overwrite existing files |
| `RUNEWARP_SERVER_HOSTNAME` | `RUNEWARP_RELAY_HOSTNAME` | Read by `runewarp relay` and `runewarp relay cert`; `RUNEWARP_SERVER_HOSTNAME` is ignored |

### Configuration files and keys

In v0.2, one `config.toml` could hold `[control]`, `[server]`, and `[client]`. In v0.3, Endpoint and Relay have separate flat TOML schemas with strict unknown-field validation:

- **Endpoint (`config.toml`):** read by `runewarp serve` and `runewarp identity`. Only `[acme]` and `[[service]]` are nested tables.
- **Relay (`relay.toml`):** read by `runewarp relay` and `runewarp relay cert`. Only `[acme]` and `[[tunnel]]` are nested tables. `runewarp relay` never reads `config.toml`.

All plural keys (`relays`, `hostnames`, `authorized-identities`, `visitor-listeners`, `tunnel-listeners`, `readiness-listeners`, `metrics-listeners`, `visitor-proxy-trusted-networks`) are array-only and reject empty arrays. Singular/plural config pairs are gone.

#### Endpoint (`config.toml`) key mapping

| v0.2 key | v0.3 key | Notes |
| --- | --- | --- |
| `log-level`, `log-format`, `otlp-traces-endpoint`, `trace-sample-ratio` | Unchanged | Stay at root of `config.toml` |
| `control.address` | `control` | Root string (`hostname[:port]`); `[control]` table removed |
| `client.server-address`, `client.server-addresses` | `relays` | Root array of 1..=256 `hostname[:port]` strings; mutually exclusive with `control` |
| `client.server-trust`, `control.trust` | Removed | Presence of `ca-file` (or `--ca-file`) selects Exclusive CA trust; omission selects system roots |
| `client.server-ca-file`, `control.ca-file` | `ca-file` | Root path; applies to every Runewarp TLS peer `serve` dials (Relays and Control); no implicit default path |
| `client.identity-dir` / `client.identity-key` | `identity-key` | Root path to one unencrypted PKCS#8 ECDSA P-256 PEM file; defaults to `$XDG_DATA_HOME/runewarp/identity.key` |
| `client.public-cert-dir` | Removed | Replaced by per-Service `service[].cert-file` and `service[].key-file` |
| `client.max-visitor-streams` | `max-visitor-streams` | Root integer (`256..=1048576`, default `16384`) |
| `client.graceful-shutdown-duration` | `graceful-shutdown-duration` | Root duration string (default `"60s"`) |
| `client.metrics-bind-address` | `metrics-listeners` | Root array of 1..=8 literal `ip:port` addresses |
| `[client.acme]` (`email`, `state-dir`) | `[acme]` (`email`, `state-dir`) | Default `state-dir` is `$XDG_STATE_HOME/runewarp/acme/` |
| `[[client.services]]` | `[[service]]` | Each block defines one Service |
| `client.services[].public-hostnames` | `service[].hostnames` | Array of DNS hostnames; omit only on a sole Catch-all Service |
| `client.services[].backend-address` | `service[].backend` | TCP `ip:port` or `host:port` |
| `client.services[].tls-mode` | `service[].tls-mode` | `"passthrough"` (default) or `"terminate"` |
| (from `public-cert-dir`) | `service[].cert-file`, `service[].key-file` | Required on every Terminate-mode `[[service]]` when `[acme]` is absent; mutually exclusive with `[acme]` |
| `client.services[].proxy-protocol` | `service[].proxy-protocol` | Optional `"v2"` |

#### Relay (`relay.toml`) key mapping

| v0.2 key | v0.3 key | Notes |
| --- | --- | --- |
| `log-level`, `log-format`, `otlp-traces-endpoint`, `trace-sample-ratio` | Unchanged | Stay at root of `relay.toml` |
| `control.address` | `control` | Root string (`hostname[:port]`); `[control]` table removed |
| `control.trust` | Removed | Presence of `ca-file` (or `--ca-file`) selects Exclusive CA trust; omission selects system roots |
| `control.ca-file` | `ca-file` | Root path; selects Exclusive CA trust for Control; no implicit default path |
| `server.hostname` | `hostname` | Root DNS hostname |
| `server.cert-dir` | `cert-file`, `key-file` | Root paths; default to `$XDG_DATA_HOME/runewarp/relay.crt` and `relay.key` when `[acme]` is absent |
| `server.identity-dir` / `server.identity-key` | `identity-key` | Managed mode only; defaults to `$XDG_DATA_HOME/runewarp/relay-identity.key` |
| `server.public-bind-address`, `server.public-bind-addresses` | `visitor-listeners` | Array of 1..=8 literal `ip:port` addresses (default `["0.0.0.0:443"]`) |
| `server.tunnel-bind-address`, `server.tunnel-bind-addresses` | `tunnel-listeners` | Array of 1..=8 literal `ip:port` addresses (default `["0.0.0.0:443"]`) |
| `server.readiness-bind-address` | `readiness-listeners` | Array of 1..=8 literal `ip:port` addresses (default unset) |
| `server.metrics-bind-address` | `metrics-listeners` | Array of 1..=8 literal `ip:port` addresses (default unset) |
| `server.graceful-shutdown-duration` | `graceful-shutdown-duration` | Root duration string (default `"60s"`) |
| `server.visitor-proxy-protocol` | `visitor-proxy-protocol` | Optional `"v2"` |
| `server.visitor-proxy-trusted-networks` | `visitor-proxy-trusted-networks` | Array of canonical IPv4/IPv6 CIDRs when `visitor-proxy-protocol = "v2"` |
| `[server.acme]` (`email`, `state-dir`) | `[acme]` (`email`, `state-dir`) | Default `state-dir` is `$XDG_STATE_HOME/runewarp/acme/` |
| `[[server.tunnels]]` | `[[tunnel]]` | Required non-empty in Static mode; forbidden in Managed mode |
| `server.tunnels[].public-hostnames` | `tunnel[].hostnames` | Array of DNS hostnames |
| `server.tunnels[].client-identity`, `server.tunnels[].client-identities` | `tunnel[].authorized-identities` | Array of `rwid_` identity fingerprints: add `rwid_` before each v0.2 hex value |

### Identity fingerprints

v0.3 writes every identity fingerprint as `rwid_` followed by the same 64 lowercase hex characters v0.2 printed. The key and the digest are unchanged, so no key rotation or re-enrollment is needed: add `rwid_` to the front of each pinned value. Bare hex is rejected everywhere, with a hint showing the `rwid_` spelling, and there is no period where both forms are accepted.

| v0.2 | v0.3 |
| --- | --- |
| `4f7b6f7a…cdef` in `client-identity` / `client-identities` | `rwid_4f7b6f7a…cdef` in `authorized-identities` |
| `runewarp client identity show` prints bare hex | `runewarp identity show` prints `rwid_` and hex |
| Logs show `client-identity=<hex>` | Logs show `endpoint-identity=rwid_<hex>` |

Scripts that compute the fingerprint with OpenSSL need the prefix too:

```sh
openssl pkey -in identity.key -pubout -outform DER | openssl dgst -sha256 -r | awk '{print "rwid_" $1}'
```

v0.2 had no Managed mode. If you ran a pre-release Managed build, Control must send `rwid_` values in `authorized_identities` in the same rollout as the new Relays: a new Relay rejects a snapshot with bare hex identities, and an older pre-release Relay can't read `rwid_` values. See [ADR 0014](adr/0014-identity-text-form.md).

### Default XDG paths

| Purpose | v0.2 default | v0.3 default |
| --- | --- | --- |
| Endpoint config | `$XDG_CONFIG_HOME/runewarp/config.toml` | `$XDG_CONFIG_HOME/runewarp/config.toml` (flat format) |
| Relay config | `$XDG_CONFIG_HOME/runewarp/config.toml` | `$XDG_CONFIG_HOME/runewarp/relay.toml` |
| Relay certificate | `$XDG_DATA_HOME/runewarp/server/cert/server.crt` | `$XDG_DATA_HOME/runewarp/relay.crt` |
| Relay certificate key | `$XDG_DATA_HOME/runewarp/server/cert/server.key` | `$XDG_DATA_HOME/runewarp/relay.key` |
| Relay CA and renewal state | `$XDG_DATA_HOME/runewarp/server/cert/server-ca.crt`, `state/` | Removed |
| Relay identity key (Managed) | `$XDG_DATA_HOME/runewarp/server/identity/server.key` | `$XDG_DATA_HOME/runewarp/relay-identity.key` |
| Relay ACME state | `$XDG_STATE_HOME/runewarp/server/acme/` | `$XDG_STATE_HOME/runewarp/acme/` |
| Endpoint identity key | `$XDG_DATA_HOME/runewarp/client/identity/client.key` | `$XDG_DATA_HOME/runewarp/identity.key` |
| Manual Service certificates | `$XDG_DATA_HOME/runewarp/client/public-cert/{host}/public.{crt,key}` | Removed (set `service[].cert-file` and `service[].key-file` per Service) |
| Endpoint ACME state | `$XDG_STATE_HOME/runewarp/client/acme/` | `$XDG_STATE_HOME/runewarp/acme/` |
| Implicit CA bundles | `client/server-ca.crt`, `control/ca.crt` | Removed (set `ca-file` or `--ca-file` explicitly) |

### Logs, metrics, and traces

Log queries that match v0.2 lines need updating:

| v0.2 | v0.3 |
| --- | --- |
| `server ...`, `client ...` message prefixes | `relay ...`, `endpoint ...` |
| `server public listener ready` | `relay visitor listener ready` |
| `server-address=`, `server-hostname=`, `client-identity=` fields | `relay-address=`, `relay-hostname=`, `endpoint-identity=` |

v0.2 had no metrics or trace export; both are new in v0.3. If you ran a pre-release build between v0.2 and v0.3, these names also changed:

| Area | Pre-release | v0.3 |
| --- | --- | --- |
| Metric prefix | `runewarp_server_*`, `runewarp_client_*` | `runewarp_relay_*`, `runewarp_endpoint_*` (`runewarp_build_info`, `target_info`, and `runewarp_acme_events_total` keep their names) |
| `runewarp_build_info` `role` label | `server`, `client` | `relay`, `endpoint` |
| `target_info` `service_name` and trace `service.name` | `runewarp-server`, `runewarp-client` | `runewarp-relay`, `runewarp-endpoint` |
| Visitor rejection `reason` | `unknown_server_hostname` | `unknown_relay_hostname` |
| Admission `limit` label | `tunnel_connection_per_client_identity` | `tunnel_connection_per_endpoint_identity` |
| Endpoint spans | `client.tunnel_connect`, `client.visitor` | `endpoint.tunnel_connect`, `endpoint.visitor` |
| Span attribute | `runewarp.server_generation` | `runewarp.relay_generation` |
| Log fields | `server-generation`, `role=server`/`role=client` | `relay-generation`, `role=relay`/`role=endpoint` |
| Log values | `reason=non-acme-server-hostname`, `scope=tunnel-connection-per-client-identity`, `config-key=server.metrics-bind-address` / `client.metrics-bind-address` | `reason=non-acme-relay-hostname`, `scope=tunnel-connection-per-endpoint-identity`, `config-key=metrics-listeners` |

The [metrics](metrics.md), [traces](traces.md), and [runtime logs](usage.md#runtime-logs) references list the current names.

### Managed session wire names

Pre-release Managed builds used Server/Client wire names. A Control serving v0.3 runtimes must use `/v1/relay/{events,state}` and `/v1/endpoint/{events,state}`, Relay input fields `hostnames` and `authorized_identities`, and Endpoint input field `relays`. The old paths are gone. Core skips the old fields (`public_hostnames`, `client_identities`, `server_addresses`) like any unknown field, so a snapshot that carries only them is rejected as missing the new ones. The Endpoint state document reports `relays` where pre-release builds reported `servers`. Managed limit labels in logs follow the same rename (`hostnames-total`, `authorized-identities-total`, `relay-addresses`, and the per-Tunnel variants). See [`managed.md`](managed.md).

### Library embedders

Code that embeds the `runewarp` crate sees the same rename in Rust symbols. The [symbol rename map](v0.3-symbol-rename-map.md) lists every renamed public item.

## Certificate migration

Core no longer runs a Relay CA or a Service CA and never renews file-based certificates. At startup, Runewarp verifies only that each configured `key-file` matches the leaf in `cert-file` and that the leaf's SANs cover the Relay hostname or Service `hostnames`.

### 1. v0.2 manual Relay certificates

You have two options when upgrading a v0.2 private-CA Relay (`server/cert/server.crt`, `server.key`, `server-ca.crt`):

- **Option A: keep your existing CA-signed Relay certificate during migration.** Point `cert-file` and `key-file` in `relay.toml` at your existing `server.crt` and `server.key` (or copy them to `$XDG_DATA_HOME/runewarp/relay.crt` and `relay.key`). On every Endpoint, set root `ca-file` explicitly to your existing `server-ca.crt`, because Runewarp no longer falls back to an implicit CA path. Runewarp no longer renews that certificate, so renewing it before expiry becomes your job.
- **Option B: replace it with a self-signed Relay certificate from `runewarp relay cert`.** Generate a new ECDSA P-256 certificate and key with no expiration date (`notAfter = 99991231235959Z`), then copy `relay.crt` to each Endpoint and point root `ca-file` at it:

```bash
runewarp relay cert --hostname tunnel.example.com
```

Because `ca-file` treats every certificate in the bundle as a trust anchor, an Endpoint trusts the self-signed `relay.crt` directly for `tunnel.example.com` without any CA. If your Endpoint also dials a private Control server in Managed mode, concatenate both PEM certificates into one `ca-file` bundle (one process-wide `ca-file` governs every Runewarp TLS peer the process dials).

### 2. v0.2 manual Service certificates (Terminate mode)

Each Terminate-mode `[[service]]` block no longer reads `client.public-cert-dir`. Choose one of:

- **Reuse existing files:** copy each `$XDG_DATA_HOME/runewarp/client/public-cert/<hostname>/public.{crt,key}` pair (or point directly at it) using `cert-file` and `key-file` inside that `[[service]]` block. Visitors that already trust your old `public-ca.crt` keep working until those leaves expire. Runewarp no longer renews them.
- **Switch to Endpoint ACME:** remove `cert-file` and `key-file` from all `[[service]]` blocks and add `[acme]` with `email = "..."` at the root of `config.toml`.

### 3. Issuing new private Service certificates

When you need new private Service certificates for Terminate mode without `[acme]`, issue them with a standard local CA tool and distribute that tool's CA certificate to Visitors:

- **With `mkcert`:**

```bash
mkcert -cert-file app.crt -key-file app.key app.example.com
# Visitors trust: "$(mkcert -CAROOT)/rootCA.pem"
```

- **With `step` (`step-cli`):**

```bash
step certificate create "Private CA" ca.crt ca.key --profile root-ca --no-password --insecure
step certificate create app.example.com app.crt app.key --profile leaf --ca ca.crt --ca-key ca.key --no-password --insecure --not-after 2160h
# Visitors trust ca.crt; --not-after is required because step leaves default to 24 hours.
```

Reference `app.crt` and `app.key` from the Service's `cert-file` and `key-file` in `config.toml`.

### 4. Relay identity is separate from the Relay certificate

In Managed mode, `runewarp relay cert` creates only the **Relay certificate** (`cert-file` / `key-file`) that Endpoints check on the Tunnel listener. The **Relay identity** (`identity-key`, default `$XDG_DATA_HOME/runewarp/relay-identity.key`) is a separate ECDSA P-256 private key that Control checks over HTTPS. Neither file is derived from the other, and rotating one does not affect the other. There is no `relay identity` command: create a new Relay identity key with `runewarp identity init --key ~/.local/share/runewarp/relay-identity.key`, or migrate the v0.2 key as shown below.

## Step-by-step upgrade procedure

### 1. Back up your v0.2 installation

Before modifying anything, keep a copy of the v0.2 binary and back up your config, data, and state directories:

```bash
cp -a "${XDG_CONFIG_HOME:-$HOME/.config}/runewarp" "${XDG_CONFIG_HOME:-$HOME/.config}/runewarp.v0.2.bak"
cp -a "${XDG_DATA_HOME:-$HOME/.local/share}/runewarp" "${XDG_DATA_HOME:-$HOME/.local/share}/runewarp.v0.2.bak"
cp -a "${XDG_STATE_HOME:-$HOME/.local/state}/runewarp" "${XDG_STATE_HOME:-$HOME/.local/state}/runewarp.v0.2.bak"
```

### 2. Migrate identity keys

Copy your v0.2.0 PKCS#8 ECDSA P-256 private key to the v0.3 path so your fingerprint stays unchanged:

- **Endpoint:**

```bash
install -d -m 0700 "${XDG_DATA_HOME:-$HOME/.local/share}/runewarp"
install -m 0600 \
  "${XDG_DATA_HOME:-$HOME/.local/share}/runewarp/client/identity/client.key" \
  "${XDG_DATA_HOME:-$HOME/.local/share}/runewarp/identity.key"
```

- **Managed Relay (skip for Static Relays):**

```bash
install -d -m 0700 "${XDG_DATA_HOME:-$HOME/.local/share}/runewarp"
install -m 0600 \
  "${XDG_DATA_HOME:-$HOME/.local/share}/runewarp/server/identity/server.key" \
  "${XDG_DATA_HOME:-$HOME/.local/share}/runewarp/relay-identity.key"
```

If an existing key is in SEC1 (`BEGIN EC PRIVATE KEY`) format, convert it to unencrypted PKCS#8 without changing the key or fingerprint:

```bash
openssl pkcs8 -topk8 -nocrypt -in old.key -out "${XDG_DATA_HOME:-$HOME/.local/share}/runewarp/identity.key"
chmod 0600 "${XDG_DATA_HOME:-$HOME/.local/share}/runewarp/identity.key"
```

Verify the Endpoint fingerprint matches the authorized value on your Relay. v0.3 prints the same digest with an `rwid_` prefix:

```bash
runewarp identity show
```

### 3. Migrate certificates and ACME state

- **Manual Relay certificate (Option A, keeping v0.2 CA-signed cert):**

```bash
install -d -m 0700 "${XDG_DATA_HOME:-$HOME/.local/share}/runewarp"
install -m 0644 "${XDG_DATA_HOME:-$HOME/.local/share}/runewarp/server/cert/server.crt" "${XDG_DATA_HOME:-$HOME/.local/share}/runewarp/relay.crt"
install -m 0600 "${XDG_DATA_HOME:-$HOME/.local/share}/runewarp/server/cert/server.key" "${XDG_DATA_HOME:-$HOME/.local/share}/runewarp/relay.key"
```

Or follow Option B above to generate a fresh self-signed `relay.crt` and `relay.key` with `runewarp relay cert --hostname <relay-hostname>`.

- **ACME state (if using `[server.acme]` or `[client.acme]`):** both roles now default to one shared directory, `$XDG_STATE_HOME/runewarp/acme/`. Create it with mode `0700`; a looser mode logs a warning at startup.
  - **Relay host:** don't copy the old `server/acme/` directory. The Relay keeps its ACME state in a new format and ignores old rustls-acme cache files, so on its first start it registers an account and orders a new certificate. Make sure it can complete a TLS-ALPN-01 challenge on TCP 443 before you switch over.
  - **Endpoint host:** copy the old `client/acme/` directory to keep its account and certificates.

```bash
install -d -m 0700 "${XDG_STATE_HOME:-$HOME/.local/state}/runewarp/acme"

# Endpoint host only:
cp -a "${XDG_STATE_HOME:-$HOME/.local/state}/runewarp/client/acme/." "${XDG_STATE_HOME:-$HOME/.local/state}/runewarp/acme/"

# cp -a carries over the old directory's mode, so restore 0700:
chmod 0700 "${XDG_STATE_HOME:-$HOME/.local/state}/runewarp/acme"
```

### 4. Rewrite configuration files

Split your v0.2 config into a flat `relay.toml` on the Relay host and a flat `config.toml` on the Endpoint host.

#### Example: Static private-CA deployment (passthrough)

**v0.2 `config.toml`:**

```toml
[server]
hostname = "tunnel.example.com"
public-bind-address = "0.0.0.0:443"
tunnel-bind-address = "0.0.0.0:443"

[[server.tunnels]]
public-hostnames = ["app.example.com"]
client-identity = "4f7b6f7a9b0f0d2b91e92c8a5df6a44e0123456789abcdef0123456789abcdef"

[client]
server-address = "tunnel.example.com"
server-trust = "ca-file"

[[client.services]]
public-hostnames = ["app.example.com"]
backend-address = "127.0.0.1:8443"
```

**v0.3 `relay.toml` (Relay host):**

```toml
hostname = "tunnel.example.com"
visitor-listeners = ["0.0.0.0:443"]
tunnel-listeners = ["0.0.0.0:443"]

[[tunnel]]
hostnames = ["app.example.com"]
authorized-identities = ["rwid_4f7b6f7a9b0f0d2b91e92c8a5df6a44e0123456789abcdef0123456789abcdef"]
```

**v0.3 `config.toml` (Endpoint host):**

```toml
relays = ["tunnel.example.com"]
# Point to your existing server-ca.crt (Option A) or the new relay.crt (Option B).
ca-file = "/etc/runewarp/server-ca.crt"

[[service]]
hostnames = ["app.example.com"]
backend = "127.0.0.1:8443"
```

#### Example: Terminate-mode Service with manual certificates

**v0.2 `config.toml` (Client excerpt):**

```toml
[client]
server-address = "tunnel.example.com"
public-cert-dir = "/etc/runewarp/public-cert"

[[client.services]]
public-hostnames = ["app.example.com"]
backend-address = "127.0.0.1:8080"
tls-mode = "terminate"
```

**v0.3 `config.toml` (Endpoint):**

```toml
relays = ["tunnel.example.com"]

[[service]]
hostnames = ["app.example.com"]
backend = "127.0.0.1:8080"
tls-mode = "terminate"
cert-file = "/etc/runewarp/public-cert/app.example.com/public.crt"
key-file = "/etc/runewarp/public-cert/app.example.com/public.key"
```

### 5. Cut over and verify

Update your service units, container entrypoints, and scripts:

- `runewarp server ...` becomes `runewarp relay ...`
- `runewarp client ...` becomes `runewarp serve ...`
- `RUNEWARP_SERVER_HOSTNAME` becomes `RUNEWARP_RELAY_HOSTNAME`

Start the v0.3 Relay and Endpoint, confirm the Tunnel connects, and send a TLS request to each Public hostname to confirm end-to-end traffic works as expected. Once verified, you can remove the old v0.2 `server/` and `client/` data/state directories and backups.

## Rollback

If you need to revert to v0.2:

1. Stop the v0.3 `runewarp relay` and `runewarp serve` processes.
2. Restore your backed-up `runewarp.v0.2.bak` config, data, and state directories (including the original `config.toml`, `client/identity/` three-file directory, and `server/cert/` directory).
3. Start the saved v0.2 binary with `runewarp server` and `runewarp client`.
