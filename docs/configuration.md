# Configuration

Use this document as the configuration reference: keys, defaults, validation rules, and example shapes. Use [`docs/usage.md`](usage.md) for the step-by-step operator workflow, [`docs/upgrading-v0.3-to-v0.4.md`](upgrading-v0.3-to-v0.4.md) when migrating from v0.3, and [`docs/managed.md`](managed.md) for the Managed-session Control protocol.

Runewarp is pre-1.0. Minor releases may include breaking CLI or configuration changes, so use the config reference that matches the version you deploy.

## Contents

- [Who configures what](#who-configures-what)
- [Routing shapes](#routing-shapes)
- [Peers and Forwards](#peers-and-forwards)
- [Config discovery and precedence](#runtime-config-discovery)
- [Flags and environment variables](#flags-and-environment-variables)
- [Default locations](#default-locations)
- [Examples](#examples)
- [Key reference](#key-reference)
- [Certificates and trust](#certificates-and-trust)
- [Config reload](#config-reload)
- [Validation rules](#validation-rules)
- [Cross-side hostname coverage](#cross-side-hostname-coverage)
- [File descriptor capacity](#file-descriptor-capacity)

## Who configures what

Endpoint and Relay use separate flat TOML files with strict unknown-field validation. One file never holds both roles.

| File | Read by | Owns |
| --- | --- | --- |
| `config.toml` | `runewarp run`, `runewarp connect`, `runewarp identity` | Tunnel dialing (`relays` or `control`), `ca-file` trust, Endpoint `identity-key`, optional Endpoint `[acme]`, `[[service]]` local Service routing, `[[forward]]` listeners and `[peers]` names |
| `relay.toml` | `runewarp relay`, `runewarp relay cert` | Relay `hostname`, listeners, Relay certificate (`cert-file`/`key-file` or `[acme]`), optional Managed `control` and `identity-key`, and static `[[tunnel]]` authorization of hosts and callers |

For [private calls](#peers-and-forwards), the Relay authorizes the caller for the host's Tunnel and the host authorizes the caller for the Service. For public ingress, routing works as follows.

- `relay.toml` owns **Public hostname authorization** (or Control supplies it in Managed mode)
- `config.toml` owns local **Service** selection
- the supported routing shapes are **Hostname mirroring**, an Endpoint with only a **Catch-all Service**, and named Services plus a **Catch-all Service**
- Relay Catch-all is not supported
- the Catch-all Service is written `visitor-hostnames = ["*"]` and always uses TLS passthrough
- startup logs each Visitor-facing Service's resolved shape and TLS mode, such as `endpoint Service: Catch-all -> tcp://127.0.0.1:8443 (passthrough)` or `endpoint Service: app.example.com, *.preview.example.com -> tcp://127.0.0.1:8080 (terminate)`

## Routing shapes

The table covers Visitor routing. Peer-only Tunnels and Services can sit alongside any of these shapes.

| Shape | Relay (`relay.toml`) | Endpoint (`config.toml`) | When to use it |
| --- | --- | --- | --- |
| **Hostname mirroring** | Every `[[tunnel]]` lists explicit `visitor-hostnames` | Every `[[service]]` lists explicit `visitor-hostnames` | You want explicit local routing per hostname set |
| **Catch-all Service** | Every `[[tunnel]]` lists explicit `visitor-hostnames` | The sole `[[service]]` sets `visitor-hostnames = ["*"]` | One local backend should receive every admitted hostname |
| **Explicit-hostname Services plus a Catch-all** | Every `[[tunnel]]` lists explicit `visitor-hostnames` | One `[[service]]` sets `visitor-hostnames = ["*"]`; the others list hostnames | Specific hostnames get their own Services, and a passthrough backend such as a reverse proxy receives the rest |

One Tunnel can cover multiple Services, and one Service can cover multiple **Public hostnames**. The grouping does not need to line up one-to-one across both sides. A Tunnel without `visitor-hostnames` serves [Peers](#peers-and-forwards) only. Services without local hostnames take no part in these shapes. A Catch-all Service still receives only Visitor traffic.

## Peers and Forwards

A **Peer** is another Endpoint, named by its exact key. Two layers authorize every call: the Relay Tunnel that hosts the callee lists the caller in `allow-peers`, and the callee's Service lists it in its own `allow-peers`. Neither implies the other.

On the host (`home`):

```toml
relays = ["relay.example.com"]

[peers]
laptop = "rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md"

# Peers only: no Visitor hostnames.
[[service]]
name = "ssh"
backend = "tcp://127.0.0.1:22"
allow-peers = ["laptop"]

# TCP and UDP on one port, for every caller the Relay admits.
[[service]]
name = "game"
backend = ["tcp://127.0.0.1:7777", "udp://127.0.0.1:7777"]
allow-peers = ["*"]
```

On the caller (`laptop`):

```toml
relays = ["relay.example.com"]

[peers]
home = "rw1lmwt4xrk2sepplkuh2v8v4pjzrldew5cwe2ryy87mjafsaj5xggqgau9hw"

[[forward]]
listen = "tcp://localhost:2222"
target = "home/ssh"

[[forward]]
listen = ["tcp://localhost:7777", "udp://localhost:7777"]
target = "home/game"
```

On the Relay, `home`'s Tunnel admits the caller:

```toml
[[tunnel]]
allow-hosts = ["rw1lmwt4xrk2sepplkuh2v8v4pjzrldew5cwe2ryy87mjafsaj5xggqgau9hw"]
allow-peers = ["rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md"]
```

Then `ssh -p 2222 localhost` on the laptop reaches `home`'s SSH, or skip the listener with `runewarp connect home/ssh` as an SSH `ProxyCommand` ([usage](usage.md#reach-a-peer)). One process can host Services and run Forwards at once with one key. The laptop needs no hosting Tunnel to call, only a caller grant.

- **Peer names.** `[peers]` maps names to [identity fingerprints](#identity-fingerprints). A name is 1 to 63 lowercase ASCII letters, digits or interior hyphens and never starts with `rw1`, which marks a key. Names resolve locally, never through DNS. In Managed mode Control may supply a directory for one-shot `runewarp connect` calls only; a local `[peers]` pin stays ahead of Control with a count-only warning when the keys differ. Persistent `[[forward]]` listeners and Service `allow-peers` resolve only literal `rw1` keys and local `[peers]` pins, never Control's directory. Compare the remote Endpoint's `rw1` fingerprint out of band (`runewarp identity show`) before pinning it in `[peers]`. An unknown name in `allow-peers` is a config error.
- **Forward targets.** `target` is `PEER/SERVICE` with exactly one slash. `PEER` is a local `[peers]` name or a literal `rw1` key, and `SERVICE` is a Service name on that peer. The Forward always uses the pinned key, even if another host offers the same Service name or Control's directory maps the alias elsewhere.
- **Listeners.** `listen` takes one URL or a list with at most one `tcp://` and one `udp://`. `localhost` or an omitted host (`tcp://:2222`) binds both `127.0.0.1` and `[::1]`; a host without IPv6 skips the second with a warning. Every listener of every Forward binds before any accepts, or startup fails. A listener off loopback logs a warning, because anyone who reaches it acts with this Endpoint's rights.
- **Services for Peers.** `allow-peers` lists exact `rw1` keys, local `[peers]` names, or `["*"]` alone to admit every present and future caller the Relay authorizes (without reloading the host). Omitting `allow-peers` disables peer ingress and `[]` denies everyone; `["*"]` is never chosen by default. Every Service requires a unique `name` of the same label rules within this Endpoint, independent of `allow-peers`. A Service needs `visitor-hostnames`, `allow-peers` or a Managed hostname opt-in. Without `visitor-hostnames` or `managed-hostnames = true` it takes no `visitor-tls`, `cert-file` or `key-file`. A `udp://` backend needs `allow-peers`. `visitor-tcp-proxy-protocol` cannot be combined with `allow-peers`: peer flows carry no address metadata. A TCP backend shared by Visitors and Peers must accept both audiences' bytes.
- **Unresolved names.** In both Static and Managed mode, a persistent Forward whose peer name is not in `[peers]` logs a warning at startup and refuses connections until a local `[peers]` pin names it. A Static `runewarp connect` to an unknown name fails at once. A Managed `runewarp connect` waits for its first snapshot and checks Control's directory if no local `[peers]` pin matches, then fails if the name is still unknown.

An Endpoint with no Services or Forwards is valid and starts idle with a warning (`no Services or Forwards are configured; Endpoint is idle`). A Forward-only Endpoint still maintains a Tunnel connection to every Relay address so it can call through any of them.

## Runtime config discovery

`-c` / `--config <PATH>` is global across all subcommands and overrides the command's default config file. `RUNEWARP_CONFIG` (Endpoint commands) and `RUNEWARP_RELAY_CONFIG` (Relay commands) mirror it; the flag wins when both are set. A path from either is explicit, so a missing file is an error. When neither is given:

- `runewarp run` and `runewarp identity` use `$XDG_CONFIG_HOME/runewarp/config.toml` (falling back to `~/.config/runewarp/config.toml`)
- `runewarp relay` and `runewarp relay cert` use `$XDG_CONFIG_HOME/runewarp/relay.toml` (falling back to `~/.config/runewarp/relay.toml`)

`runewarp relay` never reads `config.toml`, and `runewarp run` never reads `relay.toml`.

### `runewarp relay` precedence

1. An explicit `-c` / `--config <PATH>` or `RUNEWARP_RELAY_CONFIG` selects that file; a missing explicit path is an error.
2. Otherwise, the default `relay.toml` is selected when it exists.
3. Otherwise, no config file is selected and `runewarp relay` starts from flags and the environment alone, which need `hostname` (`--hostname` or `RUNEWARP_RELAY_HOSTNAME`), a certificate source (`cert-file` and `key-file`, their default paths, or `[acme]`), and, in Static mode, at least one `--tunnel` or `RUNEWARP_RELAY_TUNNELS` item.

Every [key flag and `RUNEWARP_RELAY_*` variable](#flags-and-environment-variables) applies on top of a selected file before validation, flag first, then environment, then file, and the same way without one. `--tunnel` is repeatable; each value is one Tunnel in the [compact grammar](usage.md#tunnels-from-flags). `--tunnel` items, or else `RUNEWARP_RELAY_TUNNELS` items, remove every `[[tunnel]]` from the selected file before any check, so the file's Tunnels are never validated, and startup logs `relay config: --tunnel replaces the config file's tunnel list` (or names `RUNEWARP_RELAY_TUNNELS`) when the file had any.

Passing any key flag or `--tunnel` before `cert` (`runewarp relay --hostname ... cert`) is rejected. `runewarp relay cert` accepts its own `--hostname`, `--cert-file`, and `--key-file` flags after `cert`.

### `runewarp run` precedence

1. An explicit `-c` / `--config <PATH>` or `RUNEWARP_CONFIG` selects that file; a missing explicit path is an error.
2. Otherwise, the default `config.toml` is selected when it exists.
3. Otherwise, no config file is selected and `runewarp run` starts from flags, the environment, or an enrolled installation binding (`installation-binding` / `--installation-binding` / `RUNEWARP_INSTALLATION_BINDING`, or the default `$XDG_STATE_HOME/runewarp/installation/binding.json`). When neither `relays` nor `control` is set (from `--relays`/`RUNEWARP_RELAYS`, `--control`/`RUNEWARP_CONTROL`, or `config.toml`), `runewarp run` uses the persisted binding's recorded Control address directly without rediscovery or a human bearer token, verifies the selected `identity.key` matches the bound fingerprint, and refuses to auto-create a missing key. Without `--service`, `--forward`, `RUNEWARP_SERVICES`, or `RUNEWARP_FORWARDS`, it starts idle with a warning.

[Key flags and `RUNEWARP_*` variables](#flags-and-environment-variables) apply on top of a selected file, and the same way without one. `--service` is repeatable; each value is one Service in the [compact grammar](usage.md#services-from-flags). `--service` items, or else `RUNEWARP_SERVICES` items, remove every `[[service]]` from the selected file before any check, so the file's Services are never validated, and startup logs `endpoint config: --service replaces the config file's service list` (or names `RUNEWARP_SERVICES`) when the file had any. Their `cert-file` and `key-file` paths resolve relative to the current working directory.

### `runewarp connect` precedence

`runewarp connect PEER/SERVICE` reads the same file, flags and `RUNEWARP_*` variables as `runewarp run`, with the same precedence, but it hosts nothing and binds no listener. It ignores `[[service]]`, `[[forward]]`, `[acme]` and `metrics-listeners` in the file and their variables (`RUNEWARP_SERVICES`, `RUNEWARP_FORWARDS`, `RUNEWARP_ACME*`, `RUNEWARP_METRICS_LISTENERS`), so a daemon's shared config works as is. An explicit `--service`, `--forward`, `--acme*` or `--metrics-listeners` flag fails with `--X is for runewarp run`. It needs `relays`, `control`, or a persisted installation binding (explicit `installation-binding` / `--installation-binding` / `RUNEWARP_INSTALLATION_BINDING`, or the default `$XDG_STATE_HOME/runewarp/installation/binding.json`, which uses the recorded Control address without rediscovery or a human bearer token and refuses a missing or mismatched identity key), plus the target's peer name from `[peers]`, `--peer`, `RUNEWARP_PEERS` or, in Managed mode, Control's directory.

### Material commands (`identity` and `relay cert`)

- `runewarp identity {init,show,rotate}` resolves the Endpoint key path as `--identity-key`, then `RUNEWARP_IDENTITY_KEY`, then root `identity-key` in the selected `config.toml` (explicit `-c` / `--config` or `RUNEWARP_CONFIG`, failing if missing, otherwise the default when it exists), then the default path. `init` and `rotate` are rejected in Managed mode (`RUNEWARP_CONTROL` or `RUNEWARP_INSTALLATION_BINDING` set, or `control` or `installation-binding` in the selected config) unless `--identity-key` or `RUNEWARP_IDENTITY_KEY` names the key.
- `runewarp relay cert` resolves each of `hostname`, `cert-file`, and `key-file` as its flag, then `RUNEWARP_RELAY_HOSTNAME`, `RUNEWARP_RELAY_CERT_FILE` or `RUNEWARP_RELAY_KEY_FILE`, then the key in the selected `relay.toml` (explicit `-c` / `--config` or `RUNEWARP_RELAY_CONFIG`, otherwise the default when it exists), then the default path. When the hostname comes from the flag or the environment, no `relay.toml` is required.

## Flags and environment variables

Every scalar and scalar-list key in `config.toml` and `relay.toml` also has a flag and an environment variable, named mechanically from the key. The [key reference](#key-reference) lists each one.

- **Flags** are the TOML key: `log-level` is `--log-level`. Keys in a table join with `-`: `acme.state-dir` is `--acme-state-dir`. A list takes one comma-separated value (`--relays a.example.com,b.example.com`). Repeating any flag except `--service`, `--forward`, `--peer` and `--tunnel` is an error.
- **Environment variables** are `RUNEWARP_` (Endpoint) or `RUNEWARP_RELAY_` (Relay) plus the flag in upper snake case: `RUNEWARP_ACME_STATE_DIR`, `RUNEWARP_RELAY_HOSTNAME`. A list is one comma-separated variable, named in the plural like its key (`RUNEWARP_RELAYS`).
- **Switches.** An optional table has a switch: `--acme` / `--no-acme` on the command line and `true` / `false` in `RUNEWARP_ACME` or `RUNEWARP_RELAY_ACME`. `--acme` acts as an empty `[acme]` when the file has none and keeps a configured one. Any `acme.*` key from any source also makes `[acme]` present. `--no-acme` or `false` removes `[acme]` even when the file has it, along with `acme.*` keys from lower sources. An `acme.*` key from a higher source makes `[acme]` present again, and one from the same source is an error.
- **Precedence** per key is flag, then environment, then file, then default. A list from a flag or variable replaces the file's list for that key, and startup logs one line naming the key and its source, such as `endpoint config: RUNEWARP_RELAYS replaces the config file's relays list`. `relays` and `control` are checked for mutual exclusion after merging.
- **Roles stay apart.** `runewarp run` reads `RUNEWARP_*` except `RUNEWARP_RELAY_*`; `runewarp relay` reads only `RUNEWARP_RELAY_*`. One environment can feed both roles. No Endpoint key starts with `relay-`, so `RUNEWARP_RELAYS` never collides with the Relay namespace.
- **Empty means unset.** An empty variable is ignored, so Compose `${VAR}` interpolation of an unset variable never overrides the file. An empty flag value is an error.
- **Unknown variables** in the role's namespace log a warning with a did-you-mean hint, such as `endpoint config warning: ignoring unknown environment variable RUNEWARP_LOG_LEVLE; did you mean RUNEWARP_LOG_LEVEL?`, and are otherwise ignored. Build, benchmark and test variables (`RUNEWARP_BENCH_*`, `RUNEWARP_BUILD_*`, `RUNEWARP_TEST_*` and similar) and `RUNEWARP_CLOUD` (used only by `runewarp cloud`) are skipped before UTF-8 decoding so they never interfere with `runewarp run`, `runewarp connect`, or `runewarp relay`.
- **Paths** from flags and variables resolve against the working directory, not the config file. A systemd service's working directory is `/` unless `WorkingDirectory=` sets it, so use absolute paths there.
- **Startup logs** list the keys that came from the environment and the file keys they override, by name only and never by value: `endpoint config: from environment: relays (RUNEWARP_RELAYS), log-level (RUNEWARP_LOG_LEVEL); overriding config file keys: relays`. Editing a file key that a variable shadows otherwise appears to do nothing.
- **Errors** name the flag or variable and its value, such as `RUNEWARP_MAX_VISITOR_STREAMS="10": expected ...` or `max-visitor-streams must be between 256 and 1048576 (from RUNEWARP_MAX_VISITOR_STREAMS="10")`.

- **Retired names.** `RUNEWARP_RELAY_VISITOR_PROXY_PROTOCOL` and `RUNEWARP_RELAY_VISITOR_PROXY_TRUSTED_NETWORKS` are not ignored like other unknown variables: when set and non-empty they stop the Relay with `X is no longer read; use Y`, as do the old flags and keys. See the [upgrade guide](upgrading-v0.3-to-v0.4.md).
- **Arrays of tables** take one flag per item, named after the table (`[[service]]` is `--service`, `[[forward]]` is `--forward`, `[[tunnel]]` is `--tunnel`), and one plural variable (`RUNEWARP_SERVICES`, `RUNEWARP_FORWARDS`, `RUNEWARP_RELAY_TUNNELS`) whose items are separated by spaces or newlines, so a Compose block scalar holds one item per line. Each item is in the compact grammar for [Services](usage.md#services-from-flags), [Forwards](usage.md#forwards-and-peers-from-flags) or [Tunnels](usage.md#tunnels-from-flags). Flag items beat the variable, which beats the file's list, which it replaces with the same log line as other lists. Errors name the flag or variable and the item, such as `RUNEWARP_RELAY_TUNNELS item "app.example.com=rw1bad": allow-hosts contains invalid identity ...`.

- **Peer names** take `--peer NAME=KEY`, repeatable, and `RUNEWARP_PEERS` with `NAME=KEY` items separated by spaces or newlines. Unlike a list, they merge per name: a flag or variable replaces only the names it gives and keeps the file's other `[peers]` entries. A name given twice in one source is an error.

The compact grammar mirrors every key of its table. A list-valued option continues with comma-separated pieces; an empty option value (`key=`) is an empty list and an omitted option is unset, so a key whose `[]` differs from its absence stays expressible.

## Default locations

Explicit paths inside a selected TOML file (`ca-file`, `identity-key`, `cert-file`, `key-file`, `acme.directory-ca-file`, `acme.state-dir`) resolve relative to that file's parent directory. Paths from flags and environment variables (such as `--ca-file`, `--identity-key`, `RUNEWARP_RELAY_CERT_FILE`, and the `cert-file` and `key-file` options of `--service` and `RUNEWARP_SERVICES` items) resolve relative to the current working directory. Omitted paths use the XDG defaults below.

`runewarp run`, and `runewarp relay` in Managed mode, create a missing identity key at its default path on first start, after the rest of the config validates, and log its path and fingerprint (`endpoint identity key created at ...: rw1...`), except when `runewarp run` or `runewarp connect` resolves Control from an enrolled installation binding (`binding.json`), where a missing key is always refused. An `identity-key` set by the file, a flag or a variable is never created: a missing explicit path is an error, so a typo never mints a new identity.

| Purpose | Default location |
| --- | --- |
| Endpoint config | `$XDG_CONFIG_HOME/runewarp/config.toml` or `~/.config/runewarp/config.toml` |
| Relay config | `$XDG_CONFIG_HOME/runewarp/relay.toml` or `~/.config/runewarp/relay.toml` |
| Relay certificate | `$XDG_DATA_HOME/runewarp/relay.crt` or `~/.local/share/runewarp/relay.crt` |
| Relay certificate key | `$XDG_DATA_HOME/runewarp/relay.key` or `~/.local/share/runewarp/relay.key` |
| Relay identity key (Managed mode) | `$XDG_DATA_HOME/runewarp/relay-identity.key` or `~/.local/share/runewarp/relay-identity.key` |
| Relay transport keys | `$XDG_DATA_HOME/runewarp/relay-transport.key` or `~/.local/share/runewarp/relay-transport.key` |
| Endpoint identity key | `$XDG_DATA_HOME/runewarp/identity.key` or `~/.local/share/runewarp/identity.key` |
| ACME state (Relay and Endpoint) | `$XDG_STATE_HOME/runewarp/acme/` or `~/.local/state/runewarp/acme/` |
| Management sessions (`runewarp cloud`) | `$XDG_STATE_HOME/runewarp/management/` or `~/.local/state/runewarp/management/` |
| Enrolled Endpoint installation binding (`runewarp cloud enroll`) | `$XDG_STATE_HOME/runewarp/installation/binding.json` or `~/.local/state/runewarp/installation/binding.json` |

Every Relay creates `relay-transport.key` on first start and reads it on later ones, in Static and Managed mode. No setting moves it. The Relay refuses to start when the file can't be read, parsed or created, so its data directory must be writable on first start. Never copy the file to another Relay instance, and give each Relay on one host its own `XDG_DATA_HOME`. See [Relay transport keys](security.md#relay-transport-keys).

There are no implicit default paths for `ca-file` or for Terminate-mode `service[].cert-file` and `service[].key-file`.

Data and state files sit directly in `runewarp/`, with no per-role subdirectory. The Relay and Endpoint identity keys are separate files, so the two roles never share an identity fingerprint on one host. Both roles default to one ACME state directory and keep their own `[acme]` table. The Relay writes `owner.lock` and `committed/` there, the Endpoint writes rustls-acme `cached_*` files, and certificates are keyed by hostname, so neither reads the other's certificate. Each role keeps its own ACME account, even with the same `email`. Each role creates a defaulted directory with mode `0700`. Make a shared `state-dir` you create by hand `0700` too, or both roles log a warning. See [Private file permissions](#private-file-permissions).

## Examples

Complete starter files also ship in the repository:

- [`examples/static-relay.toml`](../examples/static-relay.toml)
- [`examples/static-endpoint.toml`](../examples/static-endpoint.toml)
- [`examples/managed-relay.toml`](../examples/managed-relay.toml)
- [`examples/managed-endpoint.toml`](../examples/managed-endpoint.toml)

### Static Relay (`relay.toml`) with ACME

```toml
hostname = "relay.example.com"

[acme]
# Optional: without it the ACME account has no contact.
email = "admin@example.com"

[[tunnel]]
visitor-hostnames = ["app.example.com", "api.example.com"]
# Replace with `runewarp identity show` output.
allow-hosts = [
  "rw1faak775mpuxjhy0f9j99ma4yfcqjx3t83x4ummcpydzk0zdtehhsxsqd7a",
  "rw1j85jezja76jyay0f9j99ma4yf6g7jty2thm2gn53aykg5h0k538qfemzpe",
]
```

Omit `[acme]` to use the default self-signed files written by `runewarp relay cert` (`$XDG_DATA_HOME/runewarp/relay.crt` and `relay.key`), or set `cert-file` and `key-file` explicitly.

### Managed Relay (`relay.toml`)

```toml
control = "control.example.com"
ca-file = "/etc/runewarp/control-ca.crt"
hostname = "relay.example.com"
cert-file = "/etc/runewarp/relay.crt"
key-file = "/etc/runewarp/relay.key"
identity-key = "/etc/runewarp/relay-identity.key"
```

Managed mode requires root `control` (or `--control`), forbids `[[tunnel]]`, and requires a valid Relay identity key at `identity-key` (or its XDG default). Authorization arrives from Control after startup; the Relay stays Unready and admits no Tunnel or Visitor work until the first successful apply. See [`managed.md`](managed.md).

### Static Endpoint (`config.toml`) with passthrough and Terminate Services

```toml
relays = ["relay.example.com"]
ca-file = "/etc/runewarp/relay.crt"

[[service]]
name = "app"
visitor-hostnames = ["app.example.com", "api.example.com"]
backend = "tcp://localhost:8443"

[[service]]
name = "admin"
visitor-hostnames = ["admin.example.com"]
backend = "tcp://localhost:8080"
visitor-tls = "terminate"
cert-file = "/etc/runewarp/admin.example.com.crt"
key-file = "/etc/runewarp/admin.example.com.key"
```

### Static Endpoint with a Catch-all Service and fanout

```toml
relays = ["relay-a.example.com", "relay-b.example.com"]
ca-file = "/etc/runewarp/relay-ca.crt"

[[service]]
name = "default"
visitor-hostnames = ["*"]
backend = "tcp://127.0.0.1:443"
```

At most one `[[service]]` block may set `visitor-hostnames = ["*"]`, and it must pass TLS through. It is the Catch-all Service: an admitted hostname that matches no other Service's exact or wildcard entry goes to it. `relays` accepts 1 to 256 distinct normalized `hostname[:port]` entries.

### Managed Endpoint (`config.toml`)

```toml
control = "control.example.com"

[[service]]
name = "default"
visitor-hostnames = ["*"]
backend = "tcp://127.0.0.1:443"
```

Managed Endpoint mode omits `relays`. Relay assignments come from Control after startup; the Endpoint dials nothing until the first successful apply. Services and their backends remain local. Control sets the [Visitor routing policy](managed.md#endpoint-input). With local routing, match the Public hostnames authorized on the Relay. Assignment-only routing currently refuses every new Visitor. Create the identity key before adding `control`, or pass `--identity-key`, since `identity init` and `identity rotate` without `--identity-key` are rejected once `control` is set. See [Managed mode](usage.md#managed-mode-connect-to-a-control) for the operator walkthrough.

## Key reference

Each row lists the key's [flag and environment variable](#flags-and-environment-variables). Where two variables are listed, the first is the Endpoint's and the second the Relay's.

### Shared root keys (`config.toml` and `relay.toml`)

| Key | Flag | Environment | Required | Notes |
| --- | --- | --- | --- | --- |
| `log-level` | `--log-level` | `RUNEWARP_LOG_LEVEL` / `RUNEWARP_RELAY_LOG_LEVEL` | no | Runtime stderr log level: `off`, `error`, `warn`, `info`, `debug`, `trace`. Defaults to `"info"` for `run` and `relay`, and `"error"` for `connect`. `trace` currently behaves the same as `debug`. |
| `log-format` | `--log-format` | `RUNEWARP_LOG_FORMAT` / `RUNEWARP_RELAY_LOG_FORMAT` | no | Runtime stderr log line format: `text` or `json`. Defaults to `"text"`. |
| `otlp-traces-endpoint` | `--otlp-traces-endpoint` | `RUNEWARP_OTLP_TRACES_ENDPOINT` / `RUNEWARP_RELAY_OTLP_TRACES_ENDPOINT` | no | OTLP/HTTP protobuf URL (`http` or `https`) for span export. Unset exports nothing. Empty or `/` path appends `/v1/traces`. Credentials in the URL are rejected. See [traces](traces.md). |
| `trace-sample-ratio` | `--trace-sample-ratio` | `RUNEWARP_TRACE_SAMPLE_RATIO` / `RUNEWARP_RELAY_TRACE_SAMPLE_RATIO` | no | Parent-based sampling ratio in `0.0..=1.0`. Defaults to `1.0`. Requires `otlp-traces-endpoint`. |
| `control` | `--control` | `RUNEWARP_CONTROL` / `RUNEWARP_RELAY_CONTROL` | managed only | Control address (`hostname[:port]`, HTTPS 443 implied). Enables Managed mode. Schemes, paths, IP literals, and port `0` are rejected. |
| `ca-file` | `--ca-file` | `RUNEWARP_CA_FILE` / `RUNEWARP_RELAY_CA_FILE` | no | Path to a PEM certificate bundle selecting **Exclusive CA trust** (never combined with system roots) for every Runewarp peer the process dials over TLS (Relays and Control for `run`; Control for `relay`). Omitting it selects system roots. Fails closed if missing, unreadable, empty, or invalid. |
| `metrics-listeners` | `--metrics-listeners` | `RUNEWARP_METRICS_LISTENERS` / `RUNEWARP_RELAY_METRICS_LISTENERS` | no | Optional array of 1 to 8 distinct literal TCP socket addresses (`ip:port`) serving Prometheus metrics on `GET /metrics`. Off when unset. Empty array rejected. A bind failure logs an error (`config-key=metrics-listeners`) and disables only that listener, leaving remaining metrics listeners and the process running. See [metrics](metrics.md). |
| `graceful-shutdown-duration` | `--graceful-shutdown-duration` | `RUNEWARP_GRACEFUL_SHUTDOWN_DURATION` / `RUNEWARP_RELAY_GRACEFUL_SHUTDOWN_DURATION` | no | Graceful drain window for shutdown (and Managed drain on the Relay). Defaults to `"60s"`. Non-negative integer with `ms`, `s`, `m`, or `h` suffix. `"0s"` converges to fast shutdown. |

At `info`, Runewarp emits runtime startup, readiness, Tunnel connection lifecycle events, warnings, and errors to stderr. `debug` adds routing diagnostics and ACME challenge-handling detail. See the [operator logging contract](usage.md#runtime-logs). With `log-format = "text"`, each line uses a UTC RFC3339 timestamp, level, and message, with ANSI color only on a terminal. With `log-format = "json"`, each runtime log line is one JSON object with `timestamp`, `level`, `message`, and any structured fields as top-level keys, with no ANSI escapes. With trace export on, a JSON line inside a sampled span also carries `trace_id` and `span_id`; see [traces](traces.md#logs). Pre-logger errors (config parse/validation and CLI usage errors) stay plain text.

### Relay keys (`relay.toml`)

| Key | Flag | Environment | Required | Notes |
| --- | --- | --- | --- | --- |
| `hostname` | `--hostname` | `RUNEWARP_RELAY_HOSTNAME` | yes | **Relay hostname** identifying this Relay itself. Used for TLS SAN validation and Relay ACME. Must not appear in `tunnel[].visitor-hostnames`. |
| `cert-file` | `--cert-file` | `RUNEWARP_RELAY_CERT_FILE` | no | Path to the Relay TLS certificate PEM file. Defaults to `$XDG_DATA_HOME/runewarp/relay.crt` when `[acme]` is absent. Mutually exclusive with `[acme]`. |
| `key-file` | `--key-file` | `RUNEWARP_RELAY_KEY_FILE` | no | Path to the Relay TLS private key PEM file. Defaults to `$XDG_DATA_HOME/runewarp/relay.key` when `[acme]` is absent. Mutually exclusive with `[acme]`. |
| `identity-key` | `--identity-key` | `RUNEWARP_RELAY_IDENTITY_KEY` | managed only | Path to the Relay identity private key used to authenticate to Control. Rejected in Static mode. Defaults to `$XDG_DATA_HOME/runewarp/relay-identity.key` in Managed mode, created on first start when missing. |
| `visitor-listeners` | `--visitor-listeners` | `RUNEWARP_RELAY_VISITOR_LISTENERS` | no | Array of 1 to 8 distinct literal TCP socket addresses (`ip:port`) for Visitor TLS and Relay ACME challenges. Defaults to `["0.0.0.0:443", "[::]:443"]`; on an IPv4-only host, the implicit `[::]:443` entry is skipped with a warning. Empty array rejected. |
| `tunnel-listeners` | `--tunnel-listeners` | `RUNEWARP_RELAY_TUNNEL_LISTENERS` | no | Array of 1 to 8 distinct literal UDP socket addresses (`ip:port`) for Endpoint Tunnel connections (HTTP/3, ALPN `h3`). Defaults to `["0.0.0.0:443", "[::]:443"]`; on an IPv4-only host, the implicit `[::]:443` entry is skipped with a warning. Empty array rejected. |
| `readiness-listeners` | `--readiness-listeners` | `RUNEWARP_RELAY_READINESS_LISTENERS` | no | Optional array of 1 to 8 distinct literal TCP socket addresses (`ip:port`) for probe-only Relay readiness listeners. Off when unset. Empty array rejected. Bind failure is fatal and releases earlier reservations; all readiness listeners share the same readiness state. |
| `http-redirect-listeners` | `--http-redirect-listeners` | `RUNEWARP_RELAY_HTTP_REDIRECT_LISTENERS` | no | Optional array of 1 to 8 distinct literal TCP socket addresses (`ip:port`) for plaintext HTTP listeners that only answer with a redirect to HTTPS. Off when unset. Empty array rejected. Bind failure is fatal and releases earlier reservations. See [HTTP redirect listener](protocol.md#http-redirect-listener). |
| `http-redirect-https-port` | `--http-redirect-https-port` | `RUNEWARP_RELAY_HTTP_REDIRECT_HTTPS_PORT` | no | External HTTPS port written into redirect `Location` values, `1` to `65535`. Defaults to `443`, which is omitted from `Location`. Rejected unless `http-redirect-listeners` is set. |
| `visitor-tcp-proxy-protocol` | `--visitor-tcp-proxy-protocol` | `RUNEWARP_RELAY_VISITOR_TCP_PROXY_PROTOCOL` | no | `"v2"` requires strict PROXY protocol v2 framing on every Visitor TLS and HTTP redirect TCP connection. Omission keeps direct ingress. Never applies to Tunnel connections. |
| `visitor-tcp-proxy-trusted-networks` | `--visitor-tcp-proxy-trusted-networks` | `RUNEWARP_RELAY_VISITOR_TCP_PROXY_TRUSTED_NETWORKS` | with Visitor PROXY v2 | Non-empty array of canonical IPv4/IPv6 CIDRs whose accepted socket peers may supply Visitor metadata. Host entries require `/32` or `/128`. Rejected when `visitor-tcp-proxy-protocol` is absent. |
| `[acme]` | `--acme` / `--no-acme` | `RUNEWARP_RELAY_ACME` | no | Issues the Relay certificate for `hostname` with ACME. Mutually exclusive with `cert-file` and `key-file`. All keys are optional; see [ACME](#acme-acme). |
| `tunnel[].visitor-hostnames` | `--tunnel` item | `RUNEWARP_RELAY_TUNNELS` item | unless `allow-peers` is set | Non-empty array of **Public hostnames** routed through this Tunnel. Omit it for a peer-only Tunnel, which then gets no Visitor routing, redirect or ACME work and takes no `http-redirect` or `visitor-networks`. Each entry is exact or a [wildcard](#wildcard-public-hostnames) such as `*.preview.example.com`. Entries are unique across all Tunnels after normalization; an exact entry may sit under any wildcard and wins. Must not include `hostname` as an exact entry. `[[tunnel]]` is required non-empty in Static mode and forbidden in Managed mode. |
| `tunnel[].allow-hosts` | `--tunnel` item | `RUNEWARP_RELAY_TUNNELS` item | per static `[[tunnel]]` | Non-empty array of [identity fingerprints](#identity-fingerprints) (`rw1` and 58 lowercase Bech32m characters) of the Endpoint identities that may host for this Tunnel. Unique across all Tunnels, so each key hosts for at most one. |
| `tunnel[].allow-peers` | `--tunnel` item | `RUNEWARP_RELAY_TUNNELS` item | unless `visitor-hostnames` is set | Array of the [identity fingerprints](#identity-fingerprints) of callers that may open [Endpoint links](protocol.md#endpoint-links) to this Tunnel's hosts. Keys only, no names or wildcard. Omitting it disables peer ingress; `[]` (or `allow-peers=` in a compact item) denies every caller. A repeated key counts once. At most 256 per Tunnel and 16,384 across the Relay. A caller key may appear in many Tunnels and need not host anywhere. |
| `tunnel[].http-redirect` | `--tunnel` item | `RUNEWARP_RELAY_TUNNELS` item | no | Boolean. Whether this Tunnel's Public hostnames get a `308` to HTTPS on the [HTTP redirect listener](protocol.md#http-redirect-listener). Defaults to `true`. `false` answers them with the same empty `421` as an unknown hostname. Rejected unless `http-redirect-listeners` is set. |
| `tunnel[].visitor-networks` | `--tunnel` item | `RUNEWARP_RELAY_TUNNELS` item | no | Optional array of IPv4 or IPv6 CIDRs allowed to reach this Tunnel's Public hostnames on both Visitor TLS and HTTP redirect listeners. Omitting it allows every source; `[]` (or `visitor-networks=` in a compact item) refuses every Visitor. Bare IPs (add `/32` or `/128`) and IPv4-mapped IPv6 CIDR literals are rejected. IPv4-mapped IPv6 Visitor sources match IPv4 CIDRs; `::/0` matches native IPv6 only. Network scoping only, not authentication; behind a load balancer without `visitor-tcp-proxy-protocol = "v2"`, this matches the balancer's IP. Restricted hostnames have no `acme-tls/1` exemption, so Endpoint ACME fails closed when the CA is outside the list. |

Every listener key (`visitor-listeners`, `tunnel-listeners`, `readiness-listeners`, `metrics-listeners`, `http-redirect-listeners`) is array-only and accepts 1 to 8 distinct literal socket addresses (IPv4 or bracketed IPv6). Each address creates its own listener on the same Relay runtime; all listeners share authorization, Tunnel pools, runtime generation, admission limits, and graceful shutdown. HTTP redirect listeners have their own [admission pool](protocol.md#http-redirect-listener). Every IPv6 listener sets `IPV6_V6ONLY` on every OS, so an explicit `0.0.0.0` and `[::]` pair binds cleanly side by side and a lone `[::]` listener accepts IPv6 only (never IPv4 or IPv4-mapped peers). Startup binds all mandatory listeners (Visitor, Tunnel, readiness, HTTP redirect) before accepting work. Only the implicit default `[::]:443` entry for `visitor-listeners` and `tunnel-listeners` is skipped, with a warning, when the host has no usable IPv6 (address family unsupported or address unavailable); any explicit IPv6 bind failure or non-availability error on a mandatory listener fails startup and releases earlier sockets, while `metrics-listeners` bind failures remain non-fatal and disable only that listener. For example, to bind separate IPv4 and IPv6 addresses:

```toml
hostname = "relay.example.com"
visitor-listeners = ["192.0.2.10:443", "[2001:db8::10]:443"]
tunnel-listeners = ["192.0.2.10:443", "[2001:db8::10]:443"]
```

Each Visitor listener requests a listen backlog of 4,096 connections waiting for accept; the kernel clamps it to `net.core.somaxconn` on Linux or `kern.ipc.somaxconn` on macOS (see [Prepare DNS and the network](usage.md#1-prepare-dns-and-the-network)). HTTP redirect listeners keep Tokio's default of 128.

### Endpoint keys (`config.toml`)

| Key | Flag | Environment | Required | Notes |
| --- | --- | --- | --- | --- |
| `relays` | `--relays` | `RUNEWARP_RELAYS` | static mode | Array of 1 to 256 distinct normalized `hostname[:port]` Relay addresses (UDP 443 implied; IP literals and empty list rejected). Mutually exclusive with `control`. |
| `identity-key` | `--identity-key` | `RUNEWARP_IDENTITY_KEY` | no | Path to the Endpoint identity private key file. Defaults to `$XDG_DATA_HOME/runewarp/identity.key`, created on first start when missing (never created for enrolled operation). Any readable path works, including a systemd credential or mounted Kubernetes Secret. |
| `installation-binding` | `--installation-binding` | `RUNEWARP_INSTALLATION_BINDING` | no | Explicit path to an enrolled `binding.json` file (such as `/run/runewarp-endpoint/binding.json` staged from `LoadCredential=`; see [Enrolled Endpoint](service-manager.md#enrolled-endpoint)). Mutually exclusive with `relays` and `control`. Fails closed if missing, symlinked, non-regular, or readable by group/other (`mode & 0o077 != 0`), without creating a lock sidecar. Requires a matching existing `identity-key`. Restart-only on `SIGHUP` reload. |
| `max-visitor-streams` | `--max-visitor-streams` | `RUNEWARP_MAX_VISITOR_STREAMS` | no | Integer in `256..=1048576`, default `16384`. Shared idle-credit and active-Visitor budget across all Tunnel connections, and the size of the separate socket budget for Forwards and peer Services; clamped at Unix startup if the fd limit cannot support it. |
| `[acme]` | `--acme` / `--no-acme` | `RUNEWARP_ACME` | no | Issues Service certificates with ACME for every Terminate-mode `[[service]]` without its own `cert-file` and `key-file`. All keys are optional; see [ACME](#acme-acme). With no Service needing it, startup logs a warning. |
| `service[].managed-hostnames` | `--service` item | `RUNEWARP_SERVICES` item | no | Defaults to `false`. In Managed mode, `true` opts a named TCP Service into hostname assignment and includes its name in the hosting session's `services` inventory reported to Control (bounded at 64 KiB encoded pre-activation without truncation; backends, paths, keys, policies, and private-only Services are never sent). Omit `visitor-hostnames` and `visitor-tcp-proxy-protocol`. Set `visitor-tls = "terminate"` with `cert-file` and `key-file` to terminate assigned `supplied` TLS on the Endpoint; otherwise TLS passes through to the Local backend. The opt-in grants no access. |
| `service[].visitor-hostnames` | `--service` item | `RUNEWARP_SERVICES` item | unless `allow-peers` or Managed hostname opt-in applies | Non-empty array of **Public hostnames** accepted by this Service, each exact or a [wildcard](#wildcard-public-hostnames), or `["*"]` for the Catch-all Service. `"*"` must be the only entry, at most one Service may use it, and it can't use `visitor-tls = "terminate"`. Entries are unique across all `[[service]]` blocks after normalization; an exact entry may sit under any wildcard and wins. |
| `service[].backend` | `--service` item | `RUNEWARP_SERVICES` item | yes, per `[[service]]` | **Service target**: one URL or a list with at most one `tcp://HOST:PORT` and one `udp://HOST:PORT`. It names only the transport; `visitor-tls` sets the mode. HOST is a hostname or IP literal (IPv6 in brackets, such as `[::1]`); PORT is 1 to 65535. Visitor hostnames need a `tcp://` entry, and `udp://` needs `allow-peers`. `run --service` and `RUNEWARP_SERVICES` replace every `[[service]]`. |
| `service[].name` | `--service` item | `RUNEWARP_SERVICES` item | yes, per `[[service]]` | **Service name**, such as `web` or `ssh`: 1 to 63 lowercase ASCII letters, digits or interior hyphens, unique within this Endpoint across all Services (including the Catch-all Service). Required regardless of whether the Service serves Visitors, Peers or both. Peers also use it to select the Service. |
| `service[].allow-peers` | `--service` item | `RUNEWARP_SERVICES` item | unless `visitor-hostnames` or Managed hostname opt-in applies | Callers this Service admits: identity fingerprints or local `[peers]` names, or `["*"]` alone for every caller the Relay admits. `[]` denies everyone; omission disables peer access. Checked on every flow, independently of the Relay's `tunnel[].allow-peers`. |
| `service[].visitor-tls` | `--service` item | `RUNEWARP_SERVICES` item | no | **TLS mode**. `"passthrough"` (the default) is TLS passthrough: the backend receives the Visitor's TLS and terminates it. `"terminate"` is Terminate mode: the Endpoint terminates TLS and the backend receives plaintext TCP, with no HTTP forwarding headers; it needs named `visitor-hostnames` (with `cert-file`/`key-file` or `[acme]`) or `managed-hostnames = true` (with `cert-file` and `key-file`). |
| `service[].cert-file` | `--service` item | `RUNEWARP_SERVICES` item | terminate without `[acme]`, wildcard terminate, or managed terminate | Path to the Service certificate PEM file. Must be paired with `service[].key-file`. Allowed only with `visitor-tls = "terminate"`. A Service with its own files uses them, even when `[acme]` is set. Required on a Terminate-mode `[[service]]` when `[acme]` is absent, when its `visitor-hostnames` include a wildcard, or when `managed-hostnames = true`. No default path. |
| `service[].key-file` | `--service` item | `RUNEWARP_SERVICES` item | terminate without `[acme]`, wildcard terminate, or managed terminate | Path to the Service private key PEM file matching `service[].cert-file`. Must be paired with `service[].cert-file`. No default path. |
| `service[].visitor-tcp-proxy-protocol` | `--service` item | `RUNEWARP_SERVICES` item | no | `"v2"` emits a regenerated PROXY protocol v2 header to this Local backend on each Visitor connection. Omission preserves the byte stream. Rejected with `allow-peers`. |
| `forward[].listen` | `--forward` item | `RUNEWARP_FORWARDS` item | yes, per `[[forward]]` | One URL or a list with at most one `tcp://` and one `udp://` listener. HOST is an IP literal, `localhost` or omitted; the last two bind both loopback addresses. See [Peers and Forwards](#peers-and-forwards). |
| `forward[].target` | `--forward` item | `RUNEWARP_FORWARDS` item | yes, per `[[forward]]` | **Forward target** `PEER/SERVICE`: a peer name or `rw1` key, a slash, and a Service name on that peer. |
| `[peers]` | `--peer NAME=KEY` | `RUNEWARP_PEERS` | no | Table of peer names to identity fingerprints. Flags and the variable replace only the names they give. |

`max-visitor-streams` bounds reserved and active capacity. At saturation, a completed Visitor's replacement credit is re-advertised within a bounded window; see [Saturation recovery](protocol.md#saturation-recovery). Endpoint reconnect behavior is runtime-owned with no config knob; see [`docs/protocol.md`](protocol.md#retry-behavior).

## Certificates and trust

### Relay certificate material

Runewarp Core does not run a certificate authority. Without `[acme]`, `runewarp relay` loads `cert-file` and `key-file` (defaulting to `$XDG_DATA_HOME/runewarp/relay.crt` and `relay.key`) and checks only that:

- the private key matches the leaf certificate
- the leaf certificate's SAN covers the Relay `hostname`

It checks them again on each [config reload](#config-reload), which swaps in new contents or new paths for new Tunnel handshakes.

It performs no chain or issuer verification and reads no CA file, so any issuer works: a self-signed certificate from `runewarp relay cert`, a private CA, or a public CA. Runewarp never renews or rewrites `cert-file` or `key-file`.

`runewarp relay cert [--hostname <HOSTNAME>] [--cert-file <PATH>] [--key-file <PATH>]` writes an ECDSA P-256 private key (unencrypted PKCS#8 PEM, mode `0600`) and a self-signed leaf certificate (PEM, mode `0644`, no CA `basicConstraints`, `notAfter = 99991231235959Z`, single DNS SAN matching the normalized Relay hostname). It refuses to overwrite if either output file exists; rotating means deleting both files and rerunning `runewarp relay cert`.

When `[acme]` is enabled in `relay.toml`, Runewarp warns at startup for each `visitor-listeners` address not on TCP 443. That warning is advisory because containers and NAT may still map external TCP 443 to another local port. Relay ACME state directories should be mode `0700` (generated files use `0600`); a loose mode logs a warning, and group or other users who can write the directory can plant or replace ACME state, including the account key. The directory may be a symlink; symlinks inside it are refused. Cooperating owners on one host share the same local lock inode and committed state directory. See [Relay certificates](relay-certificates.md#relay-acme-ownership).

### ACME (`[acme]`)

`[acme]` in `relay.toml` issues the Relay certificate. In `config.toml` it issues a Service certificate for each exact hostname of every Terminate-mode `[[service]]` without its own `cert-file` and `key-file`. Its presence is the only switch: an empty `[acme]` table enables ACME with the defaults below, and nothing else enables it. The [`acme` switch](#flags-and-environment-variables) (`--acme`, `RUNEWARP_ACME=true`, `RUNEWARP_RELAY_ACME=true`) acts as an empty `[acme]` when the selected file has none and leaves a configured `[acme]` unchanged; any `acme.*` key from a flag or variable also enables it, and `--no-acme` or `false` removes it. Both roles use the TLS-ALPN-01 challenge only, so the hostname must reach Runewarp on public TCP 443.

| Key | Flag | Environment | Default | Meaning |
| --- | --- | --- | --- | --- |
| `[acme]` | `--acme` / `--no-acme` | `RUNEWARP_ACME` / `RUNEWARP_RELAY_ACME` | absent | The table's presence turns ACME on. |
| `acme.email` | `--acme-email` | `RUNEWARP_ACME_EMAIL` / `RUNEWARP_RELAY_ACME_EMAIL` | none | Account contact, sent as a `mailto:` URI. Omit it to register the account with no contact; the CA then can't email you about it. An empty string is rejected. |
| `acme.directory` | `--acme-directory` | `RUNEWARP_ACME_DIRECTORY` / `RUNEWARP_RELAY_ACME_DIRECTORY` | Let's Encrypt production (`https://acme-v02.api.letsencrypt.org/directory`) | ACME directory URL; it must be `https`. Any RFC 8555 CA that needs no External Account Binding works for the Endpoint. The Relay also needs certificates valid for more than 24 hours, its minimum remaining lifetime, so very short-lived profiles don't work there. Examples: Let's Encrypt staging (`https://acme-staging-v02.api.letsencrypt.org/directory`), step-ca or Pebble. CAs that require External Account Binding aren't supported. |
| `acme.directory-ca-file` | `--acme-directory-ca-file` | `RUNEWARP_ACME_DIRECTORY_CA_FILE` / `RUNEWARP_RELAY_ACME_DIRECTORY_CA_FILE` | system roots | PEM bundle trusted for the directory's TLS. It replaces system roots and is never combined with them, like [`ca-file`](#trust-ca-file). The Relay checks the certificate it is issued against system roots plus this bundle, so for a private CA include the root that signs issued certificates as well as the one behind the directory's TLS. Resolved relative to the config file. A missing, unreadable, empty or invalid bundle fails validation. |
| `acme.state-dir` | `--acme-state-dir` | `RUNEWARP_ACME_STATE_DIR` / `RUNEWARP_RELAY_ACME_STATE_DIR` | `$XDG_STATE_HOME/runewarp/acme/` | Writable directory for durable ACME state, shared by both roles by default. An explicit path must exist; the default is created with mode `0700` at startup after validation. Written privately. A group- or other-writable directory logs a warning and lets those users plant ACME state, including the account key; keep it `0700` if that is a risk. The path may be a symlink to a directory; symlinks inside it are refused. |

Each role caches one account per contact and directory. Changing `email` or `directory` registers a new account the next time a certificate is ordered. Changing `directory` also makes the Endpoint order new Service certificates at once, while the Relay keeps serving its current certificate until it is due for renewal, as long as that certificate still validates against system roots plus the new `directory-ca-file`. One that no longer validates, such as a private CA's certificate after its root is removed, is replaced at once, and the Relay stays unready until the new CA issues.

Enabling `[acme]` accepts the CA's terms of service on your behalf: the [Let's Encrypt Subscriber Agreement](https://letsencrypt.org/repository/) by default. Publicly trusted CAs, Let's Encrypt among them, publish every certificate they issue to public Certificate Transparency logs, so the hostnames become public. Use your own certificate files for hostnames that must stay private.

### Trust (`ca-file`)

One optional root `ca-file` (overridable by `--ca-file` and `RUNEWARP_CA_FILE` or `RUNEWARP_RELAY_CA_FILE`) selects **Exclusive CA trust** against that PEM bundle (never combined with system roots) for every Runewarp peer the process dials over TLS:

- on `runewarp run`: all Relays and Control
- on `runewarp relay`: Control (still validated at startup even in Static mode)

Omitting `ca-file` selects the system trust store. Every certificate in `ca-file` becomes a trust anchor whether or not it is a CA, so a self-signed `relay.crt` generated by `runewarp relay cert` works directly as an Endpoint's `ca-file`. A certificate with CA `basicConstraints` presented as a Relay's end-entity certificate is rejected (`CaUsedAsEndEntity`), and a hostname outside the certificate's SANs is rejected. An empty, missing, unreadable, certificate-less, or invalid `ca-file` fails closed and never falls back to system roots.

Because one `ca-file` applies to every Runewarp TLS peer the process dials, an Endpoint that dials both a private-CA Relay and a private-CA Control concatenates both PEM certificates into one `ca-file`. The same applies across trust sources: an Endpoint whose Control uses a private CA while its Relays use publicly trusted certificates must put those public roots (for Let's Encrypt, ISRG Root X1 and X2) in the bundle too, or every Relay handshake fails.

### Private file permissions

Runewarp writes private keys and ACME state private, and warns at startup when group or others have any access. It never refuses to start over a loose mode and never changes an existing mode. Both roles log the same wording for the same condition.

| Path | Written as | If group or others have access at startup |
| --- | --- | --- |
| ACME state directory (`acme.state-dir`, default or explicit) | `0700` | warn once; keep running |
| ACME cache files (account key, certificate keys, certificates, state files) | `0600`, replaced atomically | warn once per file; keep running |
| Identity keys (`identity.key`, `relay-identity.key`) | `0600`, parent `0700` | warn once; keep running |
| Relay transport keys (`relay-transport.key`) | `0600`, parent `0700` | warn once; keep running |
| TLS private keys (`relay.key` and `key-file` in `relay.toml` and `[[service]]`) | `0600` | warn once; keep running |

A group- or other-writable state directory still lets those users plant or replace ACME state, including the account key, in both roles, so keep it `0700` if that is a risk. Runewarp writes ACME state privately, warns when it's loose, and refuses symlinks inside the state directory. The configured `state-dir` itself may be a symlink. See [Security](security.md#private-file-permissions) for the reasoning.

To check existing deployments and decide whether to rotate keys, see [Security](security.md#private-file-permissions).

### Identity keys

An Endpoint or Managed Relay identity is one private key file (`identity-key`). Nothing else is stored on disk.

The file must be an unencrypted PKCS#8 PEM file with exactly one `PRIVATE KEY` block holding an ECDSA P-256 key with an uncompressed public point (OpenSSL's default). Runewarp rejects:

- SEC1 keys (`EC PRIVATE KEY`): convert without changing the fingerprint using `openssl pkcs8 -topk8 -nocrypt -in old.key -out identity.key`
- Ed25519 keys: replace an Endpoint key with `runewarp identity rotate --identity-key <path>` (`--identity-key` is required when `control` is configured); replace a Relay key with `runewarp identity rotate --identity-key <identity-key path>`
- encrypted keys, other algorithms (such as P-384 or RSA), and multi-block PEM files

A loose key logs one warning at startup and still runs (Kubernetes Secret mounts default to `0644`). See [Private file permissions](#private-file-permissions).

#### Identity fingerprints

The identity fingerprint (`allow-hosts` entry) is the SHA-256 of the key's DER SubjectPublicKeyInfo written as Bech32m with human-readable part `rw`: `rw1` followed by 58 lowercase characters, 61 in all, for example `rw1faak775mpuxjhy0f9j99ma4yfcqjx3t83x4ummcpydzk0zdtehhsxsqd7a`. Print it with `runewarp identity show` on the host that holds the key. Other tools can compute it with any Bech32m (BIP 350) encoder and check the result against [`tests/fixtures/identity/vectors.json`](../tests/fixtures/identity/vectors.json), which publishes a test key, its value and invalid values with the error each parser reports.

Runewarp matches the whole value, with no trimming or case folding, and rejects it as having the wrong length (anything but 61 characters, including a v0.3 `rwid_` value), missing the `rw1` prefix, holding a character outside the lowercase Bech32 alphabet, failing the checksum (a typo) or having non-zero padding bits. The prefix marks the value as a public key fingerprint; it grants nothing by itself. See [ADR 0018](adr/0018-identity-text-form-rw1-bech32m.md).

Runewarp builds a self-signed certificate in memory from the key on each connection attempt, with SAN `runewarp-endpoint` or `runewarp-relay`. The certificate carries no meaning beyond the public key; peers check only its fingerprint, so there is nothing to renew. `runewarp identity rotate` replaces the Endpoint key atomically; a running Endpoint picks up the new key on its next reconnect.

For Managed Relays, `identity-key` authenticates the Relay to Control and is completely separate from the Relay certificate (`cert-file` / `key-file` or `[acme]`).

### Managed Relay setup

A Managed Relay reads `identity-key` from `relay.toml`, or `$XDG_DATA_HOME/runewarp/relay-identity.key` when it is omitted. There is no `relay identity` command, and `runewarp identity` without `--identity-key` manages the Endpoint key, so create and inspect the Relay key with an explicit path:

```sh
runewarp identity init --identity-key ~/.local/share/runewarp/relay-identity.key
runewarp identity show --identity-key ~/.local/share/runewarp/relay-identity.key
```

Register the printed fingerprint with Control. If `relay.toml` sets `identity-key`, pass that path to `--identity-key` instead. Passing `--identity-key` skips `config.toml` lookup, so these commands work on a host that also runs a Managed Endpoint.

### Terminate-mode Service certificates

Each Terminate-mode `[[service]]` gets its certificate from one of two sources, chosen per Service, so the two can mix in one `config.toml`:

- **Per-Service files:** a Service that sets both `cert-file` and `key-file` uses them, even when `[acme]` is set. At startup, `runewarp run` verifies that each key matches its leaf certificate and that the leaf's SANs cover every hostname in that block's `visitor-hostnames`, with no chain or issuer verification. Runewarp never issues or renews these files.
- **Endpoint ACME (`[acme]`):** a Service without its own files uses [ACME](#acme-acme), which issues a certificate for each of its hostnames through TLS-ALPN-01. Each hostname needs public TCP 443 reachability through the Relay.

A Terminate-mode Service with neither its own files nor `[acme]` fails validation with an error naming both fixes. A wildcard Service always needs its own files, because TLS-ALPN-01 can't issue wildcard certificates. `[acme]` with no Service that uses it only logs a startup warning.

## Config reload

On Unix, the Relay and the Endpoint reload their config when they receive `SIGHUP` (`kill -HUP <pid>`, `systemctl reload runewarp-relay` or `runewarp-endpoint`, `docker kill -s HUP <container>`). The handler is installed before the process starts serving (before Relay readiness opens, and before the Endpoint dials a Relay), so `SIGHUP` never stops a running process. On other platforms there is no reload: restart to apply changes.

A reload re-reads the config file selected at startup (`relay.toml` or `config.toml`) and re-applies the startup flags and `RUNEWARP_*` variables, including overrides for Tunnels, Services, Forwards and peer names. It does not re-read the process environment, and it reads no other path. The file is validated as a whole, then compared with the running config on effective values: an edit that a startup flag or variable masks changes nothing.

A reload is applied in full or not at all. When the file fails to read, parse or validate, or changes a restart-only key, the reload is rejected and the process keeps serving its running config. A rejection that changes restart-only keys names every one of them. Once graceful or fast shutdown starts, pending reloads are discarded; a reload that has already begun applying finishes.

| Role | Reloads live | Needs a restart |
| --- | --- | --- |
| Relay | `[[tunnel]]`: `visitor-hostnames`, `allow-hosts`, `allow-peers`, `http-redirect`, `visitor-networks`, and adding, removing or reordering Tunnels; `cert-file` and `key-file`, their paths and their contents | `hostname`, `visitor-listeners`, `tunnel-listeners`, `readiness-listeners`, `metrics-listeners`, `http-redirect-listeners`, `http-redirect-https-port`, `visitor-tcp-proxy-protocol`, `visitor-tcp-proxy-trusted-networks`, `[acme]` and its keys, switching between `cert-file`/`key-file` and `[acme]` (it moves the [ACME ownership lock](relay-certificates.md#relay-acme-ownership)), `graceful-shutdown-duration`, `log-level`, `log-format`, `otlp-traces-endpoint`, `trace-sample-ratio`, `control`, `identity-key`, `ca-file`, and the mode (Static or Managed) |
| Endpoint | `[[service]]`: `visitor-hostnames`, `managed-hostnames`, `backend`, `visitor-tls` (switching between TLS modes), `visitor-tcp-proxy-protocol`, `name`, `allow-peers`, `cert-file` and `key-file` (their paths and their contents), and adding, removing or reordering Services; `[peers]` bindings; the hostnames Endpoint ACME issues for, which follow the Terminate-mode Services without their own files; Static `relays` | `control`, the `identity-key` and `ca-file` paths (their contents are already read again on each connection attempt), `[acme]` and its keys, `max-visitor-streams`, `graceful-shutdown-duration`, `metrics-listeners`, `log-level`, `log-format`, `otlp-traces-endpoint`, `trace-sample-ratio`, every `[[forward]]` (any change to the list, a `listen` or a `target` rejects the whole reload), and the mode (Static or Managed) |

### Relay reload

Without `[acme]`, every reload reads `cert-file` and `key-file` again, off the async worker, even when neither path changed, and checks them as startup does: the key matches the leaf, and the leaf covers `hostname`. A file that fails to load or check rejects the whole reload, Tunnel edits included, and the running certificate keeps serving. A new certificate serves new Tunnel handshakes; established Tunnel connections keep the session they negotiated. Endpoints pin the Relay CA ([ADR 0002](adr/0002-manual-server-ca-and-exclusive-client-trust.md)), so a certificate from a CA outside their `ca-file` (or system roots) makes every Endpoint fail its next reconnect. Replace both files before sending `SIGHUP`. A Managed Relay takes its Tunnels from Control: it logs each `SIGHUP` as `ignored` and changes nothing.

Each reload logs one line and counts one `runewarp_relay_config_reloads_total{outcome}` ([metrics](metrics.md#relay)):

- `relay config reload: outcome=applied identities-added=<n> identities-removed=<n> hostnames-added=<n> hostnames-removed=<n> connections-closed=<n> streams-reset=<n> certificate=<unchanged|replaced>` at INFO. Hostname counts are grants, exact or wildcard. `certificate=replaced` means the served certificate chain changed and adds `previous-certificate-fingerprint=<hex> certificate-fingerprint=<hex>`, the SHA-256 of each leaf's DER: a fingerprint change means a new leaf.
- `relay config reload: outcome=unchanged` at INFO: the file is valid, equivalent to the running Tunnels, and names the same certificate chain, so nothing was touched. A moved certificate file with the same contents is unchanged.
- `relay config reload: outcome=rejected: <reason>` at WARN.
- `relay config reload: outcome=ignored: Managed mode takes authorization from Control` at INFO.

Signal delivery only confirms that the signal arrived, so check this line or the metric to confirm an edit applied. What an applied reload does to live Tunnel connections, Visitor streams and Endpoint links is described in [architecture](architecture.md#live-authorization-replacement).

### Endpoint reload

The Endpoint's Services and their Terminate-mode TLS configs form one snapshot that every Tunnel connection shares, and a reload replaces it whole. Every reload reads each Service's `cert-file` and `key-file` again, off the async worker, even when neither path changed, and checks them as startup does: the key matches the leaf, and the leaf covers the Service's `visitor-hostnames`. A file that fails to load or check rejects the whole reload, Service edits included, and the running Services and certificates keep serving.

With local routing, a Visitor stream routes against the snapshot it started with, so it finishes on its old backend, `visitor-tcp-proxy-protocol` setting and certificate; new streams use the new Services. Removing a hostname refuses its new streams as `no_service`, unless a Catch-all Service is configured, which then receives them. Whether the Relay still routes that hostname is the Relay's own config. Control still owns Managed Relay addresses.

Under [assignment-only routing](managed.md#endpoint-input), removing a Service or turning off `managed-hostnames` closes its assigned streams and removes any temporary TLS-ALPN-01 challenge handling immediately, even offline; switching a Terminate-mode Service to `passthrough` closes its assigned `acme` streams and removes temporary TLS-ALPN-01 challenge handling immediately while switching new `supplied` streams to passthrough (letting established `supplied` streams finish). Re-enabling a removed grant requires a fresh publication. Changing a managed Service's TCP backend sends new streams to the new target, fences any in-flight assigned ACME attempt for that Service, and lets established streams finish. Rotating a valid supplied certificate serves new streams while established streams finish; replacing a managed Terminate-mode Service's files with incomplete, mismatched-key, or SAN-mismatched material rejects the reload and preserves the last valid certificate while unaffected names keep serving. A rejected reload changes nothing.

With `[acme]`, each hostname Endpoint ACME issues for has its own ACME runtime, and a reload adds and removes them with the Terminate-mode Services that have no files of their own. An added hostname (a new Service or hostname, or a Service whose `cert-file` and `key-file` were removed) starts issuance, logged as at startup, and serves its certificate once the CA issues it; until then its TLS handshakes fail. A removed hostname (its Service or hostname removed, or the Service given its own files) has its renewal task stopped before the reload's outcome line, logged as `endpoint acme removed: public-hostname=<hostname>` at INFO; its open streams finish on the certificate they started with. Other hostnames keep their runtimes and certificates. The `[acme]` settings themselves need a restart.

Saving `config.toml` leaves traffic unchanged. Send `SIGHUP` and check `endpoint config reload` for the outcome. A restart-only edit such as changing `log-level` rejects the entire reload, including any Service removal. The warning lists the restart keys. A startup `--service` or `RUNEWARP_SERVICES` list still replaces the file's Services on reload.

A Managed hostname opt-in updates the complete sorted Service name list reported in the hosting session's `PUT /v1/endpoint/state` `services` object (`seq` and `names`, with explicit `[]` when none opt in) without sending backends, paths, keys, policies, or private-only Services. Oversized inventories above the 64 KiB pre-activation encoded limit reject the whole reload without truncation and preserve the prior accepted inventory. Neither an opt-in nor a Hostname assignment opens a Visitor route. The Service counts below track local Visitor routes, so an opt-in alone can report `applied` with zero route changes.

Peer access reloads with the Services. A changed Service `backend` keeps established flows on the old backend and sends new flows to the new one. Removing a Service or a transport, or dropping a caller from `allow-peers`, ends the affected flows at once and closes a link no Service admits any more; other flows on the same link keep going. Each joined Tunnel connection offers what the Endpoint now hosts again, so a new Visitor or peer role needs a fresh acknowledgement from the Relay before anything is placed.

A changed `[peers]` binding is a rebind: dials to the old key are cancelled and its links retire before any new flow uses the new key. The `[[forward]]` list itself, including each `target`, is restart-only, but the name a Forward uses can rebind live. Removing a local `[peers]` pin stops the Forwards using it at once and retires their links, even if Control's directory carries the same key. Neither later Control directory updates nor a process restart select a replacement; restoring traffic requires an explicit local rebind in `[peers]` (or a literal `rw1` key). A reload that leaves an inbound `allow-peers` name unresolved is rejected.

A Static Endpoint also applies its `relays`, together with the Services or not at all. An added Relay address starts dialing, and a kept one keeps its Tunnel connections untouched. A removed address's Tunnel connections are withdrawn from placement gracefully, within `graceful-shutdown-duration`, so existing Visitors and admitted peer flows can finish before the connections close. New private links try Relays in the order of `relays`, so reordering the same addresses applies too: it keeps every Tunnel connection and open link, and only new links see the new order.

Each reload logs one line and counts one `runewarp_endpoint_config_reloads_total{outcome}` ([metrics](metrics.md#endpoint)):

- `endpoint config reload: outcome=applied services-added=<n> services-removed=<n> services-changed=<n> certificates-replaced=<n> relays-added=<n> relays-removed=<n> acme-hostnames-added=<n> acme-hostnames-removed=<n>` at INFO. A Service is matched by its `visitor-hostnames`, so changing a Service's hostnames counts one removed and one added. `services-changed` counts kept Services with a new backend, TLS mode, `visitor-tcp-proxy-protocol`, certificate path or certificate; `certificates-replaced` counts those now serving a different certificate chain. The relay counts are Static Relay addresses and stay `0` in Managed mode. The ACME counts are hostnames that gained or lost an Endpoint ACME runtime.
- `endpoint config reload: outcome=unchanged` at INFO: the file is valid and its Services, certificate chains, ACME hostnames and Static Relay addresses match the running ones, so nothing was touched.
- `endpoint config reload: outcome=rejected: <reason>` at WARN. Rejection reasons omit TOML parse snippets, unknown field names, raw `--peer`/`RUNEWARP_PEERS`, `--forward`/`RUNEWARP_FORWARDS`, and `--service`/`RUNEWARP_SERVICES` items, peer names and keys, peer Service names, and peer Service or Forward local addresses, using field or position labels instead; startup errors still quote the invalid setting.

What an applied reload does to live Visitor streams and Tunnel connections is described in [architecture](architecture.md#live-service-replacement).

## Validation rules

### General boot-time validation

- Every key or table outside `config.toml`'s or `relay.toml`'s flat schema fails strict unknown-field validation (including legacy `[client]`, `[server]`, and cross-role keys). Legacy `[control]` tables fail TOML type validation because `control` expects a string.
- Managed mode is active when an effective `control` address is present (from TOML or `--control`).
- In `relay.toml` Managed mode, `[[tunnel]]` is forbidden and a valid `identity-key` (or its XDG default) is required. In Static mode, `identity-key` is rejected and at least one `[[tunnel]]`, `--tunnel` or `RUNEWARP_RELAY_TUNNELS` item is required.
- In `config.toml`, `relays` and `control` are mutually exclusive across TOML and CLI overrides (`--relays`, `--control`). Static `run` and `connect` require 1 to 256 distinct Relay addresses. An Endpoint with no Services and no Forwards is valid and logs a warning (`no Services or Forwards are configured; Endpoint is idle`). The effective Service list is bounded at 256 entries after `--service` or `RUNEWARP_SERVICES` replacement.
- `identity-key` must name a readable, valid ECDSA P-256 PKCS#8 key.
- In `relay.toml`, `hostname` is required unless `--hostname` or `RUNEWARP_RELAY_HOSTNAME` supplies it.
- In `relay.toml`, `[acme]` is mutually exclusive with `cert-file` and `key-file`; without `[acme]`, `cert-file` and `key-file` default to `$XDG_DATA_HOME/runewarp/{relay.crt,relay.key}` and must exist, match, and cover `hostname`.
- Whenever `ca-file` or `--ca-file` is set, the PEM bundle is validated at startup (including Static `relay`) and fails closed if missing, unreadable, empty, or invalid.
- Every `tunnel[].allow-hosts` entry must be an [identity fingerprint](#identity-fingerprints) (`rw1` and 58 lowercase Bech32m characters) and unique across all `[[tunnel]]` blocks. `"*"` is rejected: hosting identities must be explicit.
- `"*"` in `tunnel[].visitor-hostnames` is rejected with its own error: it grants nothing on the Relay, so list the hostnames the Tunnel serves.
- `visitor-listeners`, `tunnel-listeners`, `readiness-listeners`, `metrics-listeners`, and `http-redirect-listeners` accept only non-empty arrays of 1 to 8 distinct literal `ip:port` addresses.
- `http-redirect-https-port` must be an integer from `1` to `65535` and requires `http-redirect-listeners`.
- `tunnel[].http-redirect` must be a boolean and requires `http-redirect-listeners`.
- `tunnel[].visitor-networks`, when present, must be an array of IPv4 or IPv6 CIDRs. Bare IPs are rejected with a hint to add `/32` or `/128`, and IPv4-mapped IPv6 CIDR literals are rejected. Omitting the key allows every source; `[]` (or `visitor-networks=` in `--tunnel` / `RUNEWARP_RELAY_TUNNELS`) refuses every Visitor.
- `graceful-shutdown-duration` must be a non-negative duration string (`ms`, `s`, `m`, `h`).
- `visitor-tcp-proxy-protocol = "v2"` requires a non-empty CIDR-only `visitor-tcp-proxy-trusted-networks` list; setting `visitor-tcp-proxy-trusted-networks` without `visitor-tcp-proxy-protocol` is rejected. The retired `visitor-proxy-protocol` and `visitor-proxy-trusted-networks` keys and flags, and non-empty `RUNEWARP_RELAY_VISITOR_PROXY_PROTOCOL` or `RUNEWARP_RELAY_VISITOR_PROXY_TRUSTED_NETWORKS`, are rejected.
- `service[].visitor-tcp-proxy-protocol`, when present, must be `"v2"`, and cannot be combined with `allow-peers`. The retired `proxy-protocol` key is an unknown field.
- A `[[tunnel]]` needs `visitor-hostnames`, `allow-peers` or both, and a `[[service]]` can also use `managed-hostnames = true` instead of local hostnames. A Tunnel without `visitor-hostnames` rejects Visitor-only keys (`http-redirect`, `visitor-networks`); a Service without `visitor-hostnames` or `managed-hostnames = true` rejects `visitor-tls`, `cert-file`, and `key-file`.
- `allow-peers` entries on a Tunnel must be identity fingerprints. On a Service they may also be local `[peers]` names, or `"*"` as the only entry; an unknown name is an error.
- `[peers]` names and Service names are 1 to 63 lowercase ASCII letters, digits or interior hyphens; peer names must not start with `rw1`. Every Service (including the Catch-all Service, Visitor-only Services, Peer-only Services, and dual-audience Services) requires a unique name independent of `allow-peers`. Missing names fail with their location and a remedy (`set name = "<name>"` in `config.toml`, or `add ,name=<name>` in `--service` / `RUNEWARP_SERVICES`).
- Two Forwards may not listen on the same transport and address.
- `service[].backend` and the `--service` and `RUNEWARP_SERVICES` target must be `tcp://HOST:PORT`, or a list of at most one `tcp://` and one `udp://` URL. `udp://` needs `allow-peers`, and Visitor hostnames need `tcp://`; `http://` and `https://` are rejected with a hint to use `tcp://` and, for a plain-HTTP app, `visitor-tls = "terminate"`; other schemes (including `tls://`, `quic://` and `dtls://`), port `0`, an unbracketed IPv6 address, and two URLs of one transport are rejected. A target without a scheme fails with a hint to write `tcp://HOST:PORT`.
- `service[].visitor-tls`, when present, must be `"passthrough"` or `"terminate"`.
- `--service`, `--tunnel`, `RUNEWARP_SERVICES` and `RUNEWARP_RELAY_TUNNELS` errors name the flag or variable and the offending item. The compact grammar rejects a missing `=` (a bare `--service` target fails with a hint to write `*=` for a Catch-all), empty names, values or pieces, unknown or repeated options, a piece after an option that takes one value, a piece after an empty list option, a non-boolean `http-redirect`, values containing `=` or whitespace, and `?`, `&`, braces, quotes, or other shell metacharacters. Duplicate normalized hostnames across Services or Tunnels, and a hosting identity in two Tunnels' `allow-hosts` lists, name the later item, and an invalid hostname error reminds you to quote wildcards.
- All explicit files and directories must exist and be readable at startup, except an omitted `acme.state-dir`, which defaults to XDG state and is created after validation succeeds.

### Endpoint TLS termination validation

- `visitor-tls = "terminate"` requires named `service[].visitor-hostnames` or `managed-hostnames = true`. The Catch-all Service (`["*"]`) passes TLS through to every admitted hostname, so it can't terminate; terminating needs at least one hostname or a Managed hostname opt-in.
- `service[].cert-file` and `service[].key-file` must be set together and are allowed only with `visitor-tls = "terminate"`. When set with `visitor-hostnames`, the certificate SANs must cover all `visitor-hostnames` in that block; when set with `managed-hostnames = true`, both files are validated for PEM, X.509, and key match at startup and reload, and SANs are matched against each assigned `supplied` exact or identical wildcard pattern.
- Without `[acme]` (or `--acme`), every Terminate-mode Service (including `managed-hostnames = true` Services) must provide both `cert-file` and `key-file`; the error names both fixes. With `[acme]`, a `managed-hostnames = true` Terminate-mode Service may omit `cert-file` and `key-file` to serve exact `acme` assignments (while `supplied` assignments still require matching files on that Service).
- `[acme]` with no Terminate-mode Service that can use ACME (neither a local Terminate-mode Service without files nor a `managed-hostnames = true` Terminate-mode Service) is valid; startup logs a warning.

### ACME validation

- Every `[acme]` key is optional in both roles; an empty `[acme]` table is valid.
- `acme.email`, when present, must not be empty; omit the key to register without a contact.
- `acme.directory` must be an `https` URL with a host.
- `acme.directory-ca-file`, when present, must name a readable PEM bundle with at least one valid certificate.

### Hostname rules

- Hostnames are validated and canonicalized once at the config seam (lowercased, trailing dot stripped).
- `tunnel[].visitor-hostnames` is required unless the Tunnel sets `allow-peers`, and is never empty.
- `service[].visitor-hostnames` is required unless the Service sets `allow-peers` or `managed-hostnames = true`, and is never empty. Omitting it never means the Catch-all. `"*"` is checked before the hostname rules: it must be the only entry, and at most one Service, the Catch-all Service, may use it; a second one is an error naming the later item.
- Hostnames must be valid DNS hostnames (ASCII letters, digits, dots, hyphens, punycode A-labels); raw Unicode and IP literals are rejected.
- Public hostnames (`tunnel[].visitor-hostnames`, `service[].visitor-hostnames`, their `--tunnel`, `--service`, `RUNEWARP_RELAY_TUNNELS` and `RUNEWARP_SERVICES` items, and Managed `tunnels[].visitor_hostnames`) must be fully qualified, with at least two labels: `app` and `localhost` are rejected, and Static config errors name the value and its key, flag or variable, while Managed rejections name the field path. Wildcard rules are unchanged. `hostname`, `relays`, and `control` are Relay and Control addresses, not Public hostnames, and still accept a single label such as `localhost`.
- `hostname`, `relays`, and `control` never accept wildcards; `tunnel[].visitor-hostnames` and `service[].visitor-hostnames` accept only the single-label form in [Wildcard Public hostnames](#wildcard-public-hostnames).
- A Terminate-mode Service that lists a wildcard must set its own `cert-file` and `key-file`, because TLS-ALPN-01 cannot issue wildcard certificates.
- The host portion of `relays[]`, `--relays`, `control`, and `--control` must be a DNS hostname; IP literals are rejected.
- Duplicate normalized `relays[]` entries, identical `tunnel[].visitor-hostnames` entries, and identical `service[].visitor-hostnames` entries are rejected; an exact entry under a wildcard is not a duplicate.
- Relay `hostname` must not appear in `tunnel[].visitor-hostnames` as an exact entry; a wildcard may cover it.

## Wildcard Public hostnames

`tunnel[].visitor-hostnames`, `service[].visitor-hostnames`, and Managed `tunnels[].visitor_hostnames` accept `*.parent.domain` beside exact hostnames:

- a wildcard matches exactly one leftmost label: `*.preview.example.com` matches `pr-1.preview.example.com`, not `preview.example.com` or `a.b.preview.example.com`
- the parent needs at least two labels (`*.com` is rejected) and at most 251 bytes; `*` anywhere else (`a.*.example.com`, `a*.example.com`, `**.example.com`) is rejected
- wildcards normalize like exact hostnames, so `*.Preview.Example.Com.` and `*.preview.example.com` collide as duplicates
- an exact entry always wins over a wildcard, including on another Tunnel or Service, which carves one name out to a different Tunnel or Local backend
- the Tunnel chosen is final: an exact Tunnel with no live connection never falls through to the wildcard Tunnel
- a wildcard may cover the Relay `hostname`, which still never routes to a Tunnel
- a wildcard grants every matching name, including names with no DNS record, so scope it to a subtree you control

A Terminate-mode wildcard Service needs `cert-file` and `key-file` holding a wildcard certificate obtained outside Runewarp, for example via DNS-01. Its SANs must cover every entry in the block: a `*.preview.example.com` SAN covers the `*.preview.example.com` entry, while `*.example.com` or `app.preview.example.com` does not. An exact terminating Service under the wildcard serves its own certificate for its name.

```toml
# relay.toml
[[tunnel]]
visitor-hostnames = ["*.preview.example.com"]
allow-hosts = ["<preview Endpoint identity>"]

[[tunnel]]
visitor-hostnames = ["admin.preview.example.com"]
allow-hosts = ["<admin Endpoint identity>"]
```

## Cross-side hostname coverage

Runewarp does not validate cross-side hostname coverage at runtime:

- under **Hostname mirroring**, repeating the explicit hostname set on both sides is an operator responsibility
- when the Endpoint uses a **Catch-all Service**, the Relay carries the explicit hostname set while the Endpoint writes `["*"]` instead, or lists only the hostnames that need their own Service; a hostname mistyped on the Endpoint then reaches the Catch-all

## File descriptor capacity

On Unix, Endpoint and Relay startup use the safe `rlimit` wrapper to raise soft `RLIMIT_NOFILE` toward hard. On macOS, its helper also respects `kern.maxfilesperproc`, which can be lower than a reported unlimited hard limit. A failed increase keeps the readable current soft limit and warns instead of failing startup. If the limit cannot be read, startup warns and retains configured capacities. Other platforms skip this adjustment.

Capacity planning reserves 512 descriptors for runtime polling, QUIC, configuration and certificates, logs, ACME, and transient accepts. The Endpoint additionally reserves one UDP socket per configured static Relay address, at most 256, or 256 sockets for the Managed snapshot address cap. Each idle credit or active Visitor occupies one budget permit; only active Visitors normally need a Local backend socket. Reserving one descriptor for every permit is conservative. Forwards and peer Services have a budget of the same size to themselves: each Forward listener, each connection a Forward accepts and each connection or UDP conversation a Service has open to its backend takes one descriptor of it, and a flow that finds none left is refused as `busy`. If the two budgets plus the reserve exceed the fd limit, startup gives each at most half of what the reserve leaves. It does so on every Endpoint, since a reload can add a Service of either kind. Static and Managed Endpoints use the same effective instance budget and report it at startup. Quiet connections still reserve up to 256 idle permits each.

The Relay accounts for three distinct Visitor socket owners: pending ClientHello intake, pending stream opens after intake releases its permit, and active routed proxies. Their fixed maxima are 4,096, 4,096, and 65,536. With `http-redirect-listeners` set, HTTP redirect connections are a fourth owner with a fixed maximum of 256, and each redirect listener socket joins the reserve; without it, the arithmetic is unchanged. If their sum plus the reserve exceeds the fd limit, startup proportionally reduces all of them and assigns integer-rounding leftovers to active proxies first. The per-source redirect limit of 32 never exceeds the effective redirect pool. Per-source intake remains capped at 256 and handshakes at 256. Neither role increases a smaller configured or fixed capacity just because more descriptors are available. One warning per role startup reports configured and effective values and the fd allowance; when the raise also failed, that warning appends the raise failure reason. Startup does not reject a valid Endpoint configuration because OS sizing takes the effective budget below 256 or even to zero; such an Endpoint offers fewer idle credits or none. Existing OS errors opening mandatory listeners or material still propagate normally.

The [per-Tunnel pending limit](protocol.md#relay-admission-and-overload) uses the effective global pending capacity after sizing. For example, with 1,088 descriptors and no HTTP redirects, the Relay allows 32 pending opens globally. If at least two Tunnels have Public hostnames, the Relay refuses new Visitors to a Tunnel once it has 28 pending placements, even when the other Tunnel is offline. A Relay with one Visitor Tunnel can use all 32 for it.

The reserve is capacity planning headroom, not a hard bound on every descriptor in the process. Arbitrary files opened by library callers, large ACME fanout, and Managed address workers retained while assignments retire can consume additional descriptors. Monitor actual usage and leave headroom for those workloads.

The packaged systemd units ([service-manager guide](service-manager.md)) already set `LimitNOFILE=131072`. For your own systemd units, set it in the unit or a `systemctl edit` override and restart the service. For containers, set both soft and hard nofile limits, for example `docker run --ulimit nofile=131072:131072 ...` or Compose `ulimits: { nofile: { soft: 131072, hard: 131072 } }`. Set limits independently for Endpoint and Relay processes. `ulimit -n` shows the shell soft limit; `ulimit -Hn` shows hard.

The lower-level Rust constructors `Relay::bind` and `Relay::bind_with_proxy` deliberately perform the same Unix fd-limit preparation as Relay role-runtime startup.
