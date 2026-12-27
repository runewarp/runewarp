# Run under a service manager

The `.deb`, `.rpm` and AUR packages install two systemd units. Each unit runs one role as a hardened system service:

| Unit | Runs | Reads | State directory |
| --- | --- | --- | --- |
| `runewarp-endpoint.service` | `runewarp run -c /etc/runewarp/config.toml` | `/etc/runewarp/config.toml` and the identity key credential | `/var/lib/runewarp-endpoint` |
| `runewarp-relay.service` | `runewarp relay -c /etc/runewarp/relay.toml` | `/etc/runewarp/relay.toml` | `/var/lib/runewarp-relay` |

Linux release tarballs carry the same files under `systemd/`. Both units run `/usr/bin/runewarp`, so if you install from a tarball, put the binary there or change `ExecStart=` in an override.

On macOS, the Homebrew formula runs the Endpoint as a login service instead: see [macOS with Homebrew](#macos-with-homebrew). Homebrew on Linux installs no service, so use the `.deb`, `.rpm` or AUR package there.

## Contents

- [What the units do](#what-the-units-do)
- [Keys and credentials](#keys-and-credentials)
- [Endpoint](#endpoint)
- [Relay](#relay)
- [Lab setup with a self-signed Relay](#lab-setup-with-a-self-signed-relay)
- [Network](#network)
- [Lifecycle](#lifecycle)
- [Overrides and logs](#overrides-and-logs)
- [macOS with Homebrew](#macos-with-homebrew)

## What the units do

- **Disabled on install.** The packages run no install scripts, so neither unit starts or is enabled until you enable it. The packages never run `systemctl preset`, but host tooling that applies presets (such as `systemctl preset-all` or a first-boot setup) can enable the units if a preset file allows it, so check with `systemctl is-enabled`.
- **Unprivileged.** `DynamicUser=yes` runs each role as a transient user with no login and no files outside its own directories. The Endpoint keeps no capabilities. The Relay keeps only `CAP_NET_BIND_SERVICE`, so it can bind port 443.
- **Fixed config.** The config path is explicit, so a missing file fails startup with `failed to read ...`. The process never falls back to flags-only mode. `ConfigurationDirectory=runewarp` creates `/etc/runewarp` if it is missing. Relative paths in a config file resolve against `/etc/runewarp`.
- **Private state.** `StateDirectory=` gives each role a mode `0700` directory under `/var/lib`, and the units point `XDG_DATA_HOME` and `XDG_STATE_HOME` at it. ACME state (`/var/lib/runewarp-<role>/runewarp/acme/`) and any key created at a default path live there and survive restarts and upgrades.
- **Restarts and limits.** `Restart=on-failure` with `RestartSec=5s`, `LimitNOFILE=131072` (see [File descriptor capacity](configuration.md#file-descriptor-capacity)), and `TimeoutStopSec=90s`.
- **Hardening.** Read-only system (`ProtectSystem=strict`), no home directories, private `/tmp` and `/dev`, kernel and cgroup protection, `MemoryDenyWriteExecute`, native system calls in `@system-service` only, address families limited to `AF_INET`, `AF_INET6`, `AF_UNIX` and `AF_NETLINK`, and `UMask=0077`. Run `systemd-analyze security runewarp-endpoint` to see the full list.

## Keys and credentials

The dynamic user can read files that are readable by everyone, such as the config and a Relay CA certificate, but it can't read a key that only root can read. Keep private keys owned by root with mode `0600` and hand them to the service with `LoadCredential=`: systemd copies each one into `/run/credentials/<unit>/<name>`, readable only by the service. Point the config at that path.

The Endpoint unit already loads `/etc/runewarp/identity.key` as the `identity.key` credential. Every other key needs one line in an override. Overrides survive package upgrades.

| Key | Role | Credential line | Config key |
| --- | --- | --- | --- |
| Endpoint identity | Endpoint | built in | `identity-key = "/run/credentials/runewarp-endpoint.service/identity.key"` |
| Enrolled installation binding | Endpoint | `LoadCredential=binding.json:/etc/runewarp/binding.json` + runtime staging ([Enrolled Endpoint](#enrolled-endpoint)) | `installation-binding = "/run/runewarp-endpoint/binding.json"` |
| Self-signed or own-CA Relay certificate key | Relay | `LoadCredential=relay.key:/etc/runewarp/relay.key` | `key-file = "/run/credentials/runewarp-relay.service/relay.key"` |
| Managed Relay identity | Relay | `LoadCredential=relay-identity.key:/etc/runewarp/relay-identity.key` | `identity-key = "/run/credentials/runewarp-relay.service/relay-identity.key"` |
| Terminate-mode Service key | Endpoint | `LoadCredential=app.key:/etc/runewarp/app.key` | the Service's `key-file = "/run/credentials/runewarp-endpoint.service/app.key"` |

Add credential lines with `sudo systemctl edit <unit>`:

```ini
[Service]
LoadCredential=relay.key:/etc/runewarp/relay.key
```

A unit fails to start if a credential's source file is missing. Certificates are public, so leave them as readable files in `/etc/runewarp` and refer to them directly (`cert-file = "relay.crt"`).

## Endpoint

The order matters: the unit fails to start until the identity key exists.

1. Create the identity key and print its fingerprint:

   ```bash
   sudo runewarp identity init --identity-key /etc/runewarp/identity.key
   sudo runewarp identity show --identity-key /etc/runewarp/identity.key
   ```

2. Register the fingerprint. In Static mode, add it to the Relay's `allow-hosts`. In Managed mode, register it with your Control operator.

3. Write `/etc/runewarp/config.toml`. Static:

   ```toml
   relays = ["relay.example.com"]
   identity-key = "/run/credentials/runewarp-endpoint.service/identity.key"

   [[service]]
   name = "default"
   visitor-hostnames = ["*"]
   backend = "tcp://127.0.0.1:8443"
   ```

   Managed: set `control` instead of `relays`, with the same `identity-key`. See [Managed mode](usage.md#managed-mode-connect-to-a-control).

4. Start it and enable it at boot:

   ```bash
   sudo systemctl enable --now runewarp-endpoint
   journalctl -u runewarp-endpoint -f
   ```

   In Static mode the Endpoint logs `endpoint ready: relay-address=...` once its first Tunnel connection is up. In Managed mode it logs `endpoint assignment convergence: status=converged` once it has a Tunnel connection to every assigned Relay.

Without `identity-key`, the Endpoint creates its own key on first start at `/var/lib/runewarp-endpoint/runewarp/identity.key`. The unit still requires `/etc/runewarp/identity.key`, so set `identity-key` as above.

### Enrolled Endpoint

To run an enrolled Endpoint at boot before login with no human session on the host, pass both `/etc/runewarp/identity.key` and `/etc/runewarp/binding.json` as systemd credentials. Never rely on `/root` (`ProtectHome=yes`) and never pre-create `/var/lib/runewarp-endpoint` (`DynamicUser=yes` owns its private state directory).

1. Create the identity key (mode `0600`, owned by `root`) and enroll it using a root-owned private temporary state directory so no files are written under `/root`:

   ```bash
   sudo runewarp identity init --identity-key /etc/runewarp/identity.key
   stage="$(sudo mktemp -d)"
   sudo chmod 0700 "$stage"
   sudo env XDG_STATE_HOME="$stage" runewarp cloud enroll --identity-key /etc/runewarp/identity.key
   sudo install -m 0600 -o root -g root "$stage/runewarp/installation/binding.json" /etc/runewarp/binding.json
   sudo rm -rf "$stage"
   ```

2. Add the binding credential and owner-only runtime staging in an override (`sudo systemctl edit runewarp-endpoint`):

   ```ini
   [Service]
   LoadCredential=binding.json:/etc/runewarp/binding.json
   RuntimeDirectory=runewarp-endpoint
   RuntimeDirectoryMode=0700
   ExecStart=
   ExecStart=/bin/sh -ec '/usr/bin/install -m 0400 /run/credentials/runewarp-endpoint.service/binding.json /run/runewarp-endpoint/binding.json && exec /usr/bin/runewarp run -c /etc/runewarp/config.toml'
   ```

   Clearing and wrapping `ExecStart=` copies `binding.json` after systemd publishes `LoadCredential=` files (systemd 247 publishes credentials only for `ExecStart=`, not `ExecStartPre=`), and `exec` replaces the shell so Runewarp keeps the main PID for `systemctl reload` and `systemctl stop`. Staging `binding.json` into the service's `0700` runtime directory at mode `0400` keeps Runewarp's strict owner-only permission check (`mode & 0o077 == 0`, no symlinks) working across systemd versions that mount `/run/credentials/<unit>` with mode `0550` and a dynamic-user ACL (such as Fedora). `identity.key` stays directly on its `LoadCredential=` path with no extra private key copy.

3. Write `/etc/runewarp/config.toml` pointing at the identity credential and the staged runtime binding (omit `relays` and `control`):

   ```toml
   identity-key = "/run/credentials/runewarp-endpoint.service/identity.key"
   installation-binding = "/run/runewarp-endpoint/binding.json"

   [[service]]
   name = "default"
   visitor-hostnames = ["*"]
   backend = "tcp://127.0.0.1:8443"
   ```

4. Enable and start at boot, then inspect the journal:

   ```bash
   sudo systemctl enable --now runewarp-endpoint
   journalctl -u runewarp-endpoint -f
   ```

The Endpoint validates `config.toml`, `binding.json` (owner-only read-only file, no symlinks, no lock sidecar), and `identity.key` (exact fingerprint match) before dialing Control or applying its first Managed snapshot. A missing or changed key fails startup without generating another key. If the network or Control is unreachable at boot, the service stays running, retries with bounded backoff (1s to 60s), and requires fresh authorization once Control answers.

Check the journal to distinguish service states:

- **Waiting for Control:** `managed session waiting: role=endpoint` followed by `managed session reconnecting: role=endpoint next-retry-delay=...` while offline or unreachable.
- **Admitted idle:** `managed session revision applied: role=endpoint` and `endpoint assignment idle: assigned-relays=0` (admitted by Control with no assigned Relays).
- **Tunnel convergence:** `endpoint assignment convergence: status=unconverged` or `partially-converged` while dialing assigned Relays, then `endpoint tunnel connection connected: ...` and `endpoint assignment convergence: status=converged`.
- **Reload rejection:** `endpoint config reload: outcome=rejected: <reason>` at WARN; the previous Services keep serving.
- **Local TLS readiness:** `endpoint Service: <hostnames> -> <backend> (terminate)` for manual Service certificates, and `endpoint acme certificate issued: public-hostname=...` or `endpoint acme cached certificate ready: ...` for Endpoint ACME.
- **Confirmed incompatibility or retirement vs unknown failure:** `incompatible Control contract: ...` (or `Control's TLS terminator requires TLS 1.3 with X25519MLKEM768`) confirms contract or TLS incompatibility on Control; `runewarp cloud enroll` reports confirmed identity or installation retirement explicitly when the management API returns a retirement error; non-`200` Control SSE responses (`401`, `403`, `410`, `5xx`) and transport errors log `control SSE response was not status 200 event-stream` (or the transport error) as an unknown failure without guessing retirement or incompatibility.

Which credential and config updates require restart:

- **`systemctl restart runewarp-endpoint` is required** after replacing any `LoadCredential=` source file (`/etc/runewarp/identity.key`, `/etc/runewarp/binding.json`, or a Service `key-file` loaded through `LoadCredential=`) because systemd copies credentials into `/run/credentials/<unit>/` only at service start. Changing `identity-key`, `installation-binding`, `control`, `ca-file` path, `[[forward]]`, or `[acme]` settings in `config.toml` also requires a restart and is rejected on `systemctl reload`.
- **`systemctl reload runewarp-endpoint` suffices** for `[[service]]` and `[peers]` edits in `config.toml` and for renewing a Service certificate/key file read directly from disk (not through `LoadCredential=`). Updating the contents of an existing `ca-file` on disk takes effect on the next Managed session or Tunnel reconnect without a restart.

### Repair after key loss

Runewarp never generates a replacement key for an enrolled installation. Keep the existing `/etc/runewarp/binding.json` intact until replacement enrollment succeeds. If `/etc/runewarp/identity.key` is lost or corrupted:

1. Stop the service: `sudo systemctl stop runewarp-endpoint`
2. Provision a replacement key without removing `/etc/runewarp/binding.json` yet:
   - If `/etc/runewarp/identity.key` is missing: `sudo runewarp identity init --identity-key /etc/runewarp/identity.key`
   - If `/etc/runewarp/identity.key` exists but is corrupted: `sudo runewarp identity rotate --identity-key /etc/runewarp/identity.key` (or move the corrupted file aside first, then run `identity init`).
3. Enroll the replacement key explicitly with `runewarp cloud enroll` using a root-owned private staging `XDG_STATE_HOME` as above, then install the new `/etc/runewarp/binding.json` (`sudo install -m 0600 -o root -g root "$stage/runewarp/installation/binding.json" /etc/runewarp/binding.json`) and remove the staging directory (`sudo rm -rf "$stage"`).
4. Start the service and verify convergence: `sudo systemctl start runewarp-endpoint && journalctl -u runewarp-endpoint -n 50`

If only `/etc/runewarp/binding.json` is lost while `/etc/runewarp/identity.key` is intact, re-run `runewarp cloud enroll --identity-key /etc/runewarp/identity.key` into a staging directory, install the recovered `binding.json`, and restart the service.

## Relay

1. Choose the certificate ([Relay certificates](relay-certificates.md)). With `[acme]`, the certificate and ACME account live in the state directory and no key needs a credential. With `runewarp relay cert` or your own files, keep the key in `/etc/runewarp` and load it as a credential.

2. Write `/etc/runewarp/relay.toml`:

   ```toml
   hostname = "relay.example.com"

   [acme]

   [[tunnel]]
   visitor-hostnames = ["app.example.com"]
   allow-hosts = ["rw1..."]
   ```

   For a Managed Relay, set `control` instead of `[[tunnel]]`, create its identity key, and load it as a credential:

   ```bash
   sudo runewarp identity init --identity-key /etc/runewarp/relay-identity.key
   sudo runewarp identity show --identity-key /etc/runewarp/relay-identity.key
   ```

   Then add `identity-key = "/run/credentials/runewarp-relay.service/relay-identity.key"` and the override line from [Keys and credentials](#keys-and-credentials). See [Run a Managed Relay](usage.md#run-a-managed-relay).

3. Start it:

   ```bash
   sudo systemctl enable --now runewarp-relay
   journalctl -u runewarp-relay -f
   ```

The unit grants the bind capability, so don't use `setcap` on the binary.

## Lab setup with a self-signed Relay

For a private network or a test host with no public CA:

```bash
sudo runewarp relay cert --hostname relay.example.com \
  --cert-file /etc/runewarp/relay.crt --key-file /etc/runewarp/relay.key
```

On the Relay, add `cert-file = "relay.crt"` and `key-file = "/run/credentials/runewarp-relay.service/relay.key"` to `relay.toml` (no `[acme]`) and load `relay.key` as a credential. Copy `relay.crt` to each Endpoint's `/etc/runewarp/` and add `ca-file = "relay.crt"` to `config.toml`. A Terminate-mode Service signed by a private CA works the same way: the certificate stays a file and its key becomes a credential. See [Private Service certificates](usage.md#private-service-certificates).

## Network

- **Relay:** allow inbound TCP 443 (Visitors) and UDP 443 (Tunnel connections). With `[acme]`, TCP 443 on the Relay hostname must be reachable from the public internet. Behind NAT, forward both transports.
- **Endpoint:** needs outbound UDP 443 to each Relay and, in Managed mode, outbound TCP to Control. It opens no inbound ports unless you set `metrics-listeners`.

## Lifecycle

- **Upgrade and manual replace.** Package upgrades replace `/usr/bin/runewarp` and the units without restarting running services or touching `/etc/runewarp` or `/var/lib/private/runewarp-<role>`. Restart active units to run the new version:

  ```bash
  sudo systemctl daemon-reload
  sudo systemctl try-restart runewarp-endpoint runewarp-relay
  journalctl -u runewarp-endpoint -n 30
  ```

  To replace a tarball binary manually, stop the unit, install the replacement binary, reload systemd if the unit changed, start the unit, and verify in the journal:

  ```bash
  sudo systemctl stop runewarp-endpoint
  sudo install -m 0755 ./runewarp /usr/bin/runewarp
  sudo systemctl daemon-reload
  sudo systemctl start runewarp-endpoint
  journalctl -u runewarp-endpoint -n 30
  ```

  Ordinary restarts and package reinstalls keep the same `/etc/runewarp/identity.key`, `/etc/runewarp/binding.json`, and `/var/lib/private/runewarp-endpoint` state.

- **Reload the Relay.** After editing `[[tunnel]]` in `relay.toml`, or renewing a Relay certificate that the service reads directly, run `sudo systemctl reload runewarp-relay`. The unit sends `SIGHUP` and the Relay applies the change without dropping connections that stay authorized ([Reload the Relay config](usage.md#reload-the-relay-config)). `systemctl reload` returns once the signal is sent, so check `journalctl -u runewarp-relay` for `relay config reload: outcome=...`. Other keys still need a restart.
- **Reload the Endpoint.** After editing `[[service]]` in `config.toml`, or renewing a Service certificate that the service reads directly, run `sudo systemctl reload runewarp-endpoint`. The unit sends `SIGHUP` and the Endpoint applies the change to new Visitor streams without dropping Tunnel connections or open streams ([Reload the Endpoint config](usage.md#reload-the-endpoint-config)). Check `journalctl -u runewarp-endpoint` for `endpoint config reload: outcome=...`. Other keys still need a restart.
- **Stop.** `systemctl stop` sends `SIGTERM`, which starts a graceful drain ([Shutdown](usage.md#shutdown)). systemd waits `TimeoutStopSec=90s`, longer than the default `graceful-shutdown-duration` of `60s`, then kills the process. If you raise `graceful-shutdown-duration`, raise `TimeoutStopSec=` in an override to match.
- **Remove.** Stop and disable the units before you remove the package, which runs no scripts and won't stop them:

  ```bash
  sudo systemctl disable --now runewarp-endpoint runewarp-relay
  ```

  Removal leaves `/etc/runewarp` and the state directories in place. systemd stores `DynamicUser` state under `/var/lib/private/runewarp-<role>`, with `/var/lib/runewarp-<role>` as a link to it.

## Overrides and logs

`sudo systemctl edit runewarp-endpoint` opens a drop-in at `/etc/systemd/system/runewarp-endpoint.service.d/override.conf`. Use it for credentials, a different `ExecStart=`, environment variables (`Environment=RUNEWARP_LOG_LEVEL=debug`) or limits. To replace `ExecStart=`, clear it first:

```ini
[Service]
ExecStart=
ExecStart=/usr/local/bin/runewarp run -c /etc/runewarp/config.toml
```

`systemctl edit` reloads systemd for you. Restart the unit to apply the change. `systemctl cat runewarp-endpoint` shows the unit with its drop-ins.

Logs go to the journal: `journalctl -u runewarp-relay` for one unit, `-f` to follow, and `-b` for the current boot. Set `log-format = "json"` for one JSON object per line. See [Runtime logs](usage.md#runtime-logs).

## macOS with Homebrew

On macOS, `brew services` runs the Endpoint as a launchd agent: as your user, while you're logged in, with `runewarp run` and no flags. There is no Relay service on macOS. The service needs a formula for Runewarp 0.4.0 or later; `brew info runewarp` shows the version.

launchd starts the agent with `HOME` set and no `XDG_*` variables, so the service reads the CLI's default paths:

| File | Path |
| --- | --- |
| Config | `~/.config/runewarp/config.toml` |
| Identity key | `~/.local/share/runewarp/identity.key` |
| ACME state | `~/.local/state/runewarp/acme/` |
| Log (stdout and stderr) | `$(brew --prefix)/var/log/runewarp.log`, which is `/opt/homebrew/var/log/runewarp.log` on Apple silicon |

If your shell sets `XDG_CONFIG_HOME`, `XDG_DATA_HOME`, `RUNEWARP_CONFIG` or `RUNEWARP_IDENTITY_KEY`, unset them for the commands below so the CLI uses the paths the service reads. The service doesn't see your shell's `RUNEWARP_*` variables either, so put settings in the config file.

1. Install, create the identity key and print its fingerprint:

   ```bash
   brew install runewarp/tap/runewarp
   runewarp identity init
   runewarp identity show
   ```

2. Register the fingerprint, as for the [systemd Endpoint](#endpoint).

3. Write `~/.config/runewarp/config.toml`. Static:

   ```toml
   relays = ["relay.example.com"]

   [[service]]
   name = "default"
   visitor-hostnames = ["*"]
   backend = "tcp://127.0.0.1:8443"
   ```

   Managed: set `control` instead of `relays`, or omit both `relays` and `control` after running `runewarp cloud enroll` (which stores `~/.local/state/runewarp/installation/binding.json` alongside the default `~/.local/share/runewarp/identity.key`). The service uses the default identity key, so leave `identity-key` unset.

4. Start it and register it to start at login:

   ```bash
   brew services start runewarp
   tail -f "$(brew --prefix)/var/log/runewarp.log"
   ```

   The Endpoint logs the same readiness lines as under systemd. `brew services info runewarp` shows whether it's running.

How the service behaves:

- **Login, not boot.** The agent starts when you log in and stops when you log out. On a headless Mac, turn on automatic login so the Endpoint comes back after a reboot. `brew services run runewarp` starts it now without registering it for login.
- **Restarts.** launchd restarts the Endpoint whenever it exits, but starts it at most once every 10 seconds. A missing or invalid config exits at once, so the same error repeats in the log about every 10 seconds until you fix the file.
- **Stop.** `brew services stop runewarp` sends `SIGTERM`, which starts a graceful drain ([Shutdown](usage.md#shutdown)), and unregisters the agent from login. launchd waits 90 seconds, longer than the default `graceful-shutdown-duration` of `60s`, then kills the process. Homebrew can't change that timeout, so keep `graceful-shutdown-duration` under 90 seconds. `brew services stop` itself returns after 60 seconds while launchd keeps waiting; add `--max-wait 0` to wait until the Endpoint exits.
- **Upgrade.** `brew upgrade runewarp` replaces the binary but doesn't restart the running Endpoint. Run `brew services restart runewarp` to drain and start the new version.
- **Logs.** Nothing rotates `runewarp.log`. Set `log-format = "json"` for one JSON object per line, and truncate the file when it grows too large.
- **Remove.** Run `brew services stop runewarp` before `brew uninstall runewarp`. Uninstalling leaves your config, identity key, ACME state and log in place.
