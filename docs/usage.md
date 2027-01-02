# Usage

This guide takes an operator from install to verified traffic. It starts with the Endpoint, the part you run next to your service, then covers your own Relay (Static mode) and a Control server (Managed mode). Use [`docs/configuration.md`](configuration.md) for the full key reference and validation rules, and [`docs/upgrading-v0.3-to-v0.4.md`](upgrading-v0.3-to-v0.4.md) if you are upgrading from v0.3.

## Contents

- [Concepts](#concepts)
- [Install](#install)
- [Create the Endpoint identity](#create-the-endpoint-identity)
- [Publish a plain-HTTP app](#publish-a-plain-http-app)
- [Static mode: run your own Relay](#static-mode-run-your-own-relay)
- [Managed mode: connect to a Control](#managed-mode-connect-to-a-control)
- [Reach a peer](#reach-a-peer)
- [Terminate TLS on the Endpoint](#terminate-tls-on-the-endpoint)
- [IPv6 and no-domain deployments](#ipv6-and-no-domain-deployments)
- [Services from flags](#services-from-flags)
- [Forwards and peers from flags](#forwards-and-peers-from-flags)
- [Tunnels from flags](#tunnels-from-flags)
- [Settings from flags and the environment](#settings-from-flags-and-the-environment)
- [Run in Docker](#run-in-docker)
- [Run under a service manager](#run-under-a-service-manager)
- [Run a Managed Relay](#run-a-managed-relay)
- [Evaluate with the Docker example](#evaluate-with-the-docker-example)
- [Metrics and traces](#metrics-and-traces)
- [Runtime logs](#runtime-logs)
- [Reload the Relay config](#reload-the-relay-config)
  - [Renew a manual Relay certificate](#renew-a-manual-relay-certificate)
- [Reload the Endpoint config](#reload-the-endpoint-config)
- [Shutdown](#shutdown)
- [Troubleshooting](#troubleshooting)

## Concepts

- An **Endpoint** can host Services, call another Endpoint's Services or do both. `runewarp run` maintains outbound QUIC **Tunnel connections** to its Relays. `runewarp connect` opens a separate connection for a single TCP flow.
- A **Relay** (`runewarp relay`) runs on a public host. It routes **Visitor** TLS by Public hostname and forwards encrypted private traffic between authorized Endpoints by key.
- A **Service** (`--service`, or `[[service]]` in `config.toml`) selects a local backend. Visitors reach a TCP target by Public hostname. Peers reach a TCP or UDP target by Service name. By default the Service passes the Visitor's TLS through to a backend that serves its own (**TLS passthrough**). `visitor-tls = "terminate"` makes the Endpoint terminate TLS and forward plaintext TCP (**Terminate mode**), for apps that speak plain HTTP.
- A **Peer** is another Endpoint, reached by its exact key through a Relay. A **Forward** (`--forward`, or `[[forward]]`) is a local listener whose connections reach one Service on a peer, and `runewarp connect` carries one connection to it on stdin and stdout. The Relay forwards these flows encrypted and never sees which Service they reach.
- An **Endpoint identity** is the fingerprint of the Endpoint's public key, `rw1` followed by 58 Bech32m characters. The matching private key stays on the Endpoint host in `identity.key`; the fingerprint is safe to share.

| Mode | Who tells the Endpoint which Relays to dial | Who authorizes Public hostnames | Use it when |
| --- | --- | --- | --- |
| **Static** | `relays` in your `config.toml` | `[[tunnel]]` in your `relay.toml` | You run your own Relay |
| **Managed** | Control, over a Managed session | Control | A Control operator runs the Relays for you |

Both modes keep Services, Forwards and backends on your Endpoint, in flags or your local `config.toml`.

## Install

Install Runewarp with one of the channels in the [README](../README.md#install), then check it:

```bash
runewarp --version
runewarp --help
```

One binary carries every role: `runewarp run` (Endpoint), `runewarp connect` (one-shot Peer TCP connection), `runewarp cloud` (management origin sign-in, session management, and Endpoint enrollment for managed Runewarp), `runewarp relay` (Relay), `runewarp relay cert` (self-signed Relay certificate), and `runewarp identity` (identity keys). Each has `--help`.

`runewarp cloud` accepts `--cloud <HOST[:PORT]>` (beating `RUNEWARP_CLOUD`, defaulting to `cloud.runewarp.com`) on every subcommand:

- `runewarp cloud login [--enroll [--identity-key <PATH>] [--name <NAME>]]`: verifies the management origin's OAuth metadata and paired Control address over TLS 1.3 with X25519MLKEM768, prints the verified verification URL, user code, and optional direct URL for manual entry in any browser or device, polls the verified token endpoint until authorization completes, and stores one protected per-origin bearer session under `$XDG_STATE_HOME/runewarp/management/` (`~/.local/state/runewarp/management/`). Denial, expiry, cancellation (`SIGINT`/`SIGTERM`), or any other failure exits non-zero, requires restarting `runewarp cloud login`, and leaves any previously stored session untouched. Passing `--enroll` runs a separate proof-of-possession enrollment step after login succeeds; if enrollment fails or is declined, the command exits non-zero while leaving the saved login session intact.
- `runewarp cloud enroll [--identity-key <PATH>] [--name <NAME>] [--json]`: enrolls an explicitly selected existing ECDSA P-256 Endpoint identity key (`--identity-key`, `RUNEWARP_IDENTITY_KEY`, `identity-key` in `config.toml`, or the default XDG key path) without placing or using any human bearer token on the host, and never creates or rotates a key. It verifies the management origin and paired Control address, lets you supply or edit the installation name, proves possession of the key with short-lived one-use challenges, displays the verified environment, paired Control, installation name, user code, comparison fingerprint, full `rw1...` identity, and approving account and user identity, requires interactive confirmation (`y`/`yes`) on the originating terminal after approval is displayed (rejecting non-TTY pipes and pre-supplied input), binds final consent to the approved request, owner, installation name, and full key, recovers from uncertain finalize replies using the original private handle and a fresh proof, and atomically persists only the verified installation metadata (environment, paired Control address, installation ID, and full `rw1...` fingerprint) under lock to `$XDG_STATE_HOME/runewarp/installation/binding.json` (`0700` directory, `0600` file, separate from human sessions, keys, and `config.toml`). Existing bindings are never silently replaced or moved. After enrollment, both `runewarp run` and `runewarp connect` use the recorded Control address directly without rediscovery or a human bearer token (surviving `runewarp cloud logout` and restarts) while validating that the selected `identity.key` matches the bound fingerprint and never auto-creating a missing key; explicit `relays` or `control` settings keep independent Static and Control setups working. If only `binding.json` is lost while `identity.key` remains intact, re-run `runewarp cloud enroll` to recover it through fresh approval of the same active key (`--json` writes one secret-free JSON object to stdout and prompts to stderr).
- `runewarp cloud status [--json]` and `runewarp cloud account show [--json]`: query `GET /v1/account` with the stored bearer session. `status` distinguishes signed out, signed in, unauthorized or revoked, and unreachable while keeping local origin, issuer, and Control metadata visible. `--json` emits one secret-free JSON object on stdout and diagnostics on stderr.
- `runewarp cloud domain add <DOMAIN> [--request-id <ID>] [--json]`, `runewarp cloud domain list [--json]`, `runewarp cloud domain show <ID> [--json]`, `runewarp cloud domain verify <ID> [--json]`, and `runewarp cloud domain release <ID> [--expected-version <VERSION>] [--request-id <ID>] [--json]`: request, inspect, verify, and explicitly release authority over customer Domain claims for managed Runewarp from any machine with a management session without editing your DNS or local configuration. Every claim displays the canonical Domain name and Account owner, the direct DNS TXT proof records returned by the management server (in a dedicated TXT namespace such as `_runewarp-challenge`, plus a separate wildcard-parent TXT proof for single-label wildcards), and the applicable alias or CNAME destination. Single-label wildcards (`*.parent.example`) cover one leftmost label under `parent.example`, never the parent itself or deeper labels. Output distinguishes `proof`, `attachment`, `certificate`, and `routing` states and surfaces uncertainty (which blocks expansion), proof loss, dispute/freeze (requiring fresh Account-bound proof after dispute resolution; DNS proof alone cannot transfer ownership), unsupported apex refusals, and pending withdrawal/enforcement. Verifying a Domain claim never publishes a hostname on its own (publish separately with `runewarp cloud gateway publish`). `release` requires an interactive Unix terminal (rejecting non-TTY and pre-supplied input, with prompts on stderr only), requires typing the exact canonical domain name and recent verification (`runewarp cloud login` and explicit retry if prompted), binds to the original immutable claim ID and `--expected-version` (rejecting stale versions, replacement claims, and release during pending enforcement), and preserves `--request-id` (`Idempotency-Key`) across bounded retries on uncertain replies. `--json` emits one secret-free JSON value on stdout and diagnostics on stderr.
- `runewarp cloud endpoint list [--json]`, `runewarp cloud endpoint show <ID> [--json]`, `runewarp cloud endpoint rename <ID> <NAME> --expected-version <VERSION> [--json]`, and `runewarp cloud endpoint retire <ID> [--expected-version <VERSION>] [--json]`: inspect, rename, and retire enrolled Endpoints from any machine with a management session, without needing the Endpoint's `identity.key` or `binding.json`. `list` and `show` emit one secret-free JSON value with `--json` and distinguish last-known Service inventory, inventory freshness (`fresh`, `stale`, `unknown`), confirmed contract incompatibility, retirement (including pending vs enforced status), and unknown connection failures. `show` prints the full `rw1...` fingerprint for independent comparison and a copyable local `[peers]` / `--peer` entry for active Endpoints without editing local config or pins. `rename` requires the immutable Endpoint ID and `--expected-version` so stale requests fail without affecting a replacement Endpoint that reused an alias. `retire` requires an interactive terminal, prints the full `rw1...` fingerprint, requires typing the exact current Endpoint name, rechecks the immutable ID, version, name, and identity before committing, and reports pending server-side enforcement when returned (`202 Accepted` or `enforcement: "pending"`). Expired-proof or recent-verification challenges exit non-zero without auto-retrying and direct you to run `runewarp cloud login` and retry explicitly. None of these commands rotate keys or edit local `[peers]` pins or `config.toml`.
- `runewarp cloud gateway list [--json]`, `runewarp cloud gateway create --endpoint <ID> [--name <NAME>] [--endpoint-version <VERSION>] [--request-id <ID>] [--json]`, `runewarp cloud gateway show <ID> [--json]`, `runewarp cloud gateway rename <ID> <NAME> --expected-version <VERSION> [--json]`, `runewarp cloud gateway publish <SERVICE> [--gateway <ID>] [--hostname <HOSTNAME>] [--http-redirect <BOOL>] [--request-id <ID>] [--json]`, `runewarp cloud gateway unpublish <HOSTNAME> [--gateway <ID>] [--assignment-id <ID>] [--request-id <ID>] [--json]`, `runewarp cloud gateway target <ID> --endpoint <ENDPOINT_ID> [--expected-version <VERSION>] [--endpoint-version <VERSION>] [--request-id <ID>] [--json]`, `runewarp cloud gateway suspend <ID> [--expected-version <VERSION>] [--request-id <ID>] [--json]`, `runewarp cloud gateway resume <ID> [--expected-version <VERSION>] [--request-id <ID>] [--json]`, and `runewarp cloud gateway delete <ID> [--expected-version <VERSION>] [--request-id <ID>] [--json]`: create, inspect, rename, publish, withdraw, move, suspend, resume, and delete persistent public ingress Gateways for managed Runewarp from any machine with a management session without editing local `config.toml`, keys, `binding.json`, or `[peers]` pins or mutating private Caller grants. When no Gateway target exists, `list`, missing `show`, `publish`, and `unpublish` suggest explicit creation (`runewarp cloud gateway create --endpoint <ENDPOINT_ID>`) and stop; when multiple Gateways exist, `publish` and `unpublish` require `--gateway <ID>`. `create` requires an explicitly selected enrolled Endpoint ID (never inferred from the CLI machine), displays that Endpoint's name, immutable ID, version, comparison fingerprint, and full `rw1...` identity before you assign hostnames, publishes no Service, binds uncertain replies to the original request ID (`Idempotency-Key` / `--request-id`) to reuse existing allocations across retries, and prints `--request-id` for manual recovery when uncertainty remains or provisioning fails with a retained allocation. `list` and `show` distinguish `provisioning`, `provisioning_failed` (allocation retained for retry), `active`, `suspended`, `deleted`, pending enforcement, and missing targets, and `--json` emits one secret-free JSON value on stdout while sending diagnostics to stderr. `rename` updates by immutable Gateway ID with `--expected-version`, preserves the stable public address, and rejects stale versions cleanly without retargeting another Gateway. `publish` assigns either the Gateway's provider hostname or an explicit customer hostname or single-label wildcard (`*.parent.example`) to an opted-in Service with fresh inventory without changing other names or local configuration, previews signed-in identity, Account owner, Gateway, target Endpoint and fingerprint, Service, address, and HTTP redirect behavior on stderr (never stdout), requires interactive Unix terminal confirmation with default no (`[y/N]`, rejecting non-TTY and pre-supplied input), and aborts without committing on stale versions, stale inventory, or target changes. `unpublish` withdraws an exact hostname or literal wildcard pattern by immutable assignment ID, refuses a child name as a request to remove a covering wildcard, preserves other addresses and private Peer access, reports failed save, pending withdrawal, and confirmed completion separately, and binds retries to the original `--assignment-id` and `--request-id` so a replacement assignment is never silently withdrawn. `target` moves a Gateway to a different enrolled Endpoint while preserving its stable public address, previews old and new Endpoint identities, fingerprints, offline old target status, stale inventory, missing or unopted Services (allowing confirmation with unmatched assignments remaining inactive), affected hostnames, and potential downtime on stderr, requires interactive confirmation (`[y/N]`) and recent verification, rechecks Gateway and Endpoint IDs/versions/identities before committing, and never schedules automatic activation on an interrupted move (reporting pending enforcement and requiring a fresh explicit retry with `--request-id` for uncertain replies). `suspend` stops public ingress while preserving the stable address, private calls, and private Caller grants after interactive `[y/N]` confirmation, and `resume` checks recent verification, previews affected names, target status, stale/missing Services, and pending enforcement, requires interactive `[y/N]` confirmation, and never schedules automatic activation if interrupted. `delete` checks recent verification, binds to the immutable Gateway ID and `--expected-version`, requires typing the current Gateway display name exactly on an interactive Unix terminal, rechecks ID, version, and display name before committing so reusing a name on a replacement Gateway cannot redirect an old request, and reports pending vs enforced completion cleanly.
- `runewarp cloud grant list [--caller <ID>] [--host <ID>] [--json]`, `runewarp cloud grant create --caller <ID> --host <ID> [--caller-version <VERSION>] [--host-version <VERSION>] [--request-id <ID>] [--json]`, and `runewarp cloud grant revoke <ID> [--expected-version <VERSION>] [--request-id <ID>] [--json]`: inspect, create, and revoke directional Caller grants (`caller -> host` only; reverse access is never inferred) between enrolled Endpoints from any machine with a management session, including offline peers. Every command identifies Endpoints by stable IDs and versions, displays names and full `rw1...` fingerprints, explains that a host Service with `allow-peers = ["*"]` accepts all present and future Relay-admitted callers, emits safe secret-free JSON under `--json` with errors off stdout, requires interactive terminal confirmation with pre-commit rechecks for mutations, preserves the original `request_id` (`Idempotency-Key`) across uncertain replies (and prints `--request-id` for manual retries), and distinguishes `pending` from `enforced` including on identical regrants. During `runewarp cloud enroll` (and `runewarp cloud login --enroll`), if the approval response offers existing callers, none are selected by default, selecting any requires separate consent, stale selections are rejected as a whole without writing `binding.json`, human credentials stay off the enrolling host, and declining preserves any saved management login.
- `runewarp cloud session list [--json]` and `runewarp cloud session revoke <ID>`: list active management sessions (`GET /v1/sessions`, showing stable session ID, creation time, last-use time, current-session marker, and sanitized device label) and revoke a session by ID (`DELETE /v1/sessions/<ID>`). If the server requires recent verification, Runewarp prints guidance to run `runewarp cloud login` and retry the command explicitly instead of auto-retrying.
- `runewarp cloud logout [--all]`: revokes the current session (`DELETE /v1/sessions/current`) or all sessions (`DELETE /v1/sessions`) and removes the matching local session under lock without touching Endpoint `identity.key` or `config.toml` files. If a concurrent `runewarp cloud login` replaces the local session while logout is in flight, logout keeps the newer session. If the management server is unreachable, Runewarp still removes the matching local session and reports uncertain remote revocation on stderr (`logout --all` exits non-zero because global sign-out could not be confirmed).

Runewarp reads config from the XDG config directory by default, so most commands need no flags:

| File | Default path |
| --- | --- |
| Endpoint config | `~/.config/runewarp/config.toml` |
| Relay config | `~/.config/runewarp/relay.toml` |
| Endpoint identity key | `~/.local/share/runewarp/identity.key` |

`$XDG_CONFIG_HOME`, `$XDG_DATA_HOME`, and `$XDG_STATE_HOME` override the base directories. Pass `-c <path>` (before or after the subcommand) to use another config file. See [Default locations](configuration.md#default-locations) for every path.

## Create the Endpoint identity

Upgrading from v0.3 keeps your existing key and its path; only the fingerprint's text form changes from `rwid_` to `rw1` (see [Identity fingerprints](upgrading-v0.3-to-v0.4.md#identity-fingerprints)). From v0.2, follow [Migrate identity keys](upgrading-v0.2-to-v0.3.md#2-migrate-identity-keys) instead, so the Endpoint keeps the identity your Relay or Control already trusts.

`runewarp run` creates the key at its default path on first start and logs its fingerprint (`endpoint identity key created at ...: rw1...`). To get the fingerprint before the first start, for example to authorize it on a Relay first, create the key yourself:

```bash
runewarp identity init
```

This writes `identity.key` with mode `0600` under the XDG data directory and prints the fingerprint. Rerunning `init` leaves an existing valid key alone. An `identity-key` set in `config.toml`, by `--identity-key` or by `RUNEWARP_IDENTITY_KEY` is never created by `run`: a missing explicit path is an error, so a typo never mints a new identity. Print the fingerprint again at any time:

```bash
runewarp identity show
runewarp identity show --json
```

`runewarp identity show` runs completely offline and prints the full canonical `rw1...` fingerprint; `--json` outputs the full `rw1...` identity, short comparison fingerprint, algorithm (`ECDSA P-256`), base64 DER SPKI, and resolved key path for independent offline comparison before approving an enrollment. The fingerprint is a public value; share it with whoever runs your Relay or Control. To compute it without Runewarp, see [Identity fingerprints](configuration.md#identity-fingerprints).

In Managed mode (`control` in `config.toml`, or `RUNEWARP_CONTROL`), `identity init` and `identity rotate` refuse to run without `--identity-key` or `RUNEWARP_IDENTITY_KEY`, so a Managed key is never replaced by accident. Pass the key path explicitly in that case:

```bash
runewarp identity rotate --identity-key ~/.local/share/runewarp/identity.key
```

`runewarp identity` finds the key like `run` does: `--identity-key`, then `RUNEWARP_IDENTITY_KEY`, then `identity-key` in `config.toml`, then the default path.

### Rotate the identity

A running Endpoint reads its key on every Tunnel connection and Managed session attempt, so swap the key file only after the new fingerprint is authorized. Create the new key beside the old one, authorize it, then move it into place:

```bash
key=~/.local/share/runewarp/identity.key
runewarp identity init --identity-key "$key.new"   # prints the new fingerprint
```

- Static: add the new fingerprint to the Relay's `allow-hosts` beside the old one and [reload the Relay](#reload-the-relay-config).
- Managed: ask your Control operator to enroll the new fingerprint beside the old one.

Then install the new key. Once the Endpoint has reconnected, remove the old fingerprint (in Static mode, edit `relay.toml` and reload again):

```bash
mv "$key.new" "$key"
```

`runewarp identity rotate` replaces the key in place in one step. Use it only when an outage until the new fingerprint is authorized is acceptable, such as replacing a compromised key.

## Publish a plain-HTTP app

Most home-lab apps, such as Jellyfin, Home Assistant, or Grafana, speak plain HTTP. One `runewarp run` command publishes one at `https://` with a certificate from Let's Encrypt and no config file on the Endpoint:

```bash
runewarp run --relays relay.example.com --acme \
  --service jellyfin.example.com=tcp://127.0.0.1:8096,name=jellyfin,visitor-tls=terminate
```

`visitor-tls=terminate` puts the Service in Terminate mode: the Endpoint terminates Visitor TLS with an ACME certificate and forwards plaintext TCP to the app. Terminate mode adds no HTTP forwarding headers such as `X-Forwarded-For` or `X-Forwarded-Proto`, and the app sees connections from the Endpoint unless the Service adds `visitor-tcp-proxy-protocol=v2`, so configure the app's public URL (`https://jellyfin.example.com`) if it builds absolute links or redirects. An app that serves its own TLS drops `visitor-tls=terminate` and keeps the default, TLS passthrough. Repeat `--service` for more apps; see [Services from flags](#services-from-flags) for the full grammar.

With `--acme`, the Endpoint registers an account with Let's Encrypt, which accepts the [Let's Encrypt Subscriber Agreement](https://letsencrypt.org/repository/), and every issued hostname appears in public Certificate Transparency logs. Keep a hostname private by giving its Service its own `cert-file` and `key-file` instead (see [Terminate TLS on the Endpoint](#terminate-tls-on-the-endpoint)).

Two kinds of readiness show in the Endpoint's log, and they are independent. Tunnel readiness: `endpoint ready: relay-address=<addr>` in Static mode, or `endpoint assignment convergence: status=converged` in Managed mode. Certificate readiness per hostname: `endpoint acme certificate issued: public-hostname=<hostname>` after first issuance, which needs the Tunnel connection for its challenge, or `endpoint acme cached certificate ready` at startup when a cached certificate is reused. Until a hostname has a certificate, its TLS handshakes fail. Confirm HTTPS readiness with `curl https://<hostname>/`.

### Static: your own Relay

You need a Relay set up as in [Static mode](#static-mode-run-your-own-relay), then:

1. **Identity.** On the Endpoint host, run `runewarp identity init` and copy the printed `rw1` fingerprint. The Relay must authorize it before the Endpoint connects, so create it now rather than on first start.
2. **Authorization.** In the Relay's `relay.toml`, authorize the hostname for that fingerprint, then [reload the Relay](#reload-the-relay-config):

   ```toml
   [[tunnel]]
   visitor-hostnames = ["jellyfin.example.com"]
   allow-hosts = ["<your rw1 Endpoint fingerprint>"]
   ```

   A Relay without `relay.toml` takes the same Tunnel as `--tunnel "jellyfin.example.com=$ENDPOINT"`, with `ENDPOINT` set to the fingerprint (see [Tunnels from flags](#tunnels-from-flags)).

3. **DNS and network.** Point `jellyfin.example.com` at the Relay hostname with a CNAME. Visitors and the ACME TLS-ALPN-01 challenge both reach the Endpoint through the Relay's TCP 443, so it must be open to the internet.
4. **Start the Endpoint.** Add `--ca-file relay.crt` when the Relay uses a self-signed (`runewarp relay cert`) or private-CA certificate:

   ```bash
   runewarp run --relays relay.example.com --acme \
     --service jellyfin.example.com=tcp://127.0.0.1:8096,name=jellyfin,visitor-tls=terminate
   ```

5. **Verify.** After `endpoint acme certificate issued: public-hostname=jellyfin.example.com`, run `curl https://jellyfin.example.com/`.

### Managed: a Control assigns your Relays

1. **Identity.** Run `runewarp identity init` and send the printed `rw1` fingerprint to your Control operator. (`runewarp run` would also create it on first start and log the fingerprint.)
2. **Authorization.** Your Control operator enrolls the fingerprint, assigns `jellyfin.example.com` to you, and points it at their Relays. Ask for the Control address and, only if Control uses a private CA, its CA certificate.
3. **DNS and network.** The Control operator handles public DNS and the Relays' TCP 443. Your Endpoint needs only outbound TCP to Control and outbound UDP to the assigned Relays.
4. **Start the Endpoint.** Add `--ca-file control-ca.crt` when Control uses a private CA, after reading [Trust for Control and Relays](#trust-for-control-and-relays):

   ```bash
   runewarp run --control control.example.com --acme \
     --service jellyfin.example.com=tcp://127.0.0.1:8096,name=jellyfin,visitor-tls=terminate
   ```

5. **Verify.** After `endpoint assignment convergence: status=converged` and `endpoint acme certificate issued: public-hostname=jellyfin.example.com`, run `curl https://jellyfin.example.com/`.

## Static mode: run your own Relay

The recommended setup uses `[acme]` on the Relay for a Let's Encrypt certificate and TLS passthrough to a backend that terminates its own TLS. Application keys and plaintext never reach the Relay.

### 1. Prepare DNS and the network

On a host with a public IP:

- create an A record, an AAAA record, or both for the **Relay hostname** (`relay.example.com`) pointing to the host; see [IPv6 and no-domain deployments](#ipv6-and-no-domain-deployments) for IPv6-only hosts and setups without a purchased domain
- point each **Public hostname** at the Relay hostname with a CNAME (or at the same IP)
- allow inbound TCP 443 (Visitors and ACME) and UDP 443 (Endpoint Tunnel connections); `visitor-listeners` and `tunnel-listeners` change the bind addresses
- let the Relay bind port 443: use the [packaged systemd unit](service-manager.md#relay), run it as root, in a container that maps the ports, or grant the binary `CAP_NET_BIND_SERVICE` with `sudo setcap cap_net_bind_service=+ep "$(command -v runewarp)"`
- behind NAT, a load balancer, or port mapping, forward both transports to the configured listeners

For bursty Visitor traffic, check the kernel's listen-queue cap. Each Visitor listener requests a backlog of 4,096, which the kernel clamps to `net.core.somaxconn` on Linux (default 4,096) or `kern.ipc.somaxconn` on macOS (default 128). On macOS, a burst beyond the cap resets connections before the Relay accepts them.

### 2. Choose the Relay certificate

| Path | When to use it | What to do |
| --- | --- | --- |
| Relay ACME (Let's Encrypt by default) | Publicly routable Relay hostname | Add `[acme]` to `relay.toml`, or run `runewarp relay --acme` |
| Self-signed | Private deployments with no CA | Run `runewarp relay cert --hostname relay.example.com`, then set each Endpoint's `ca-file` to the printed `relay.crt` |
| Your own files | An existing public or private CA | Set `cert-file` and `key-file` in `relay.toml`; set Endpoint `ca-file` if the CA is not in system roots |

`runewarp relay cert` writes an ECDSA P-256 key and a self-signed certificate with no expiry to `$XDG_DATA_HOME/runewarp/relay.crt` and `relay.key` (override with `--cert-file` and `--key-file`). It refuses to overwrite either file; to rotate, delete both, rerun it, and give Endpoints the new `relay.crt`.

On first boot with `[acme]`, the Relay stays unready until it holds a validated certificate, which needs TCP 443 on the Relay hostname reachable from the internet. Keep the ACME state directory mode `0700`. See [Relay certificates](relay-certificates.md#relay-acme-ownership).

Every `[acme]` key is optional, so an empty table works, and both roles read the same keys. ACME accepts the CA's terms of service for you: the [Let's Encrypt Subscriber Agreement](https://letsencrypt.org/repository/) by default. Publicly trusted CAs publish each issued hostname to public Certificate Transparency logs. `email` is optional; without it the account has no contact and the CA can't email you about it. `directory` points at another ACME CA, such as Let's Encrypt staging for testing, and `directory-ca-file` trusts a private CA's directory. Changing `email` or `directory` registers a new account. See [ACME](configuration.md#acme-acme).

### 3. Write the configs

Create the Endpoint identity first ([above](#create-the-endpoint-identity)), then put its fingerprint in the Relay config. Starter files: [`examples/static-relay.toml`](../examples/static-relay.toml) and [`examples/static-endpoint.toml`](../examples/static-endpoint.toml).

Relay, `~/.config/runewarp/relay.toml`:

```toml
hostname = "relay.example.com"

# Omit [acme] when you use `runewarp relay cert` or your own cert-file and key-file.
[acme]
# Optional: without it the ACME account has no contact.
email = "admin@example.com"

[[tunnel]]
visitor-hostnames = ["app.example.com", "api.example.com"]
# Replace with `runewarp identity show` output from the Endpoint host.
allow-hosts = ["rw1faak775mpuxjhy0f9j99ma4yfcqjx3t83x4ummcpydzk0zdtehhsxsqd7a"]
```

Endpoint, `~/.config/runewarp/config.toml`:

```toml
relays = ["relay.example.com"]

[[service]]
name = "default"
visitor-hostnames = ["*"]
backend = "tcp://127.0.0.1:8443"
```

That Endpoint has one **Catch-all Service**: the Relay decides which Public hostnames reach this Endpoint, and the Endpoint forwards all of them to one backend. To route hostnames to different backends, give each `[[service]]` its own unique `name` and `visitor-hostnames`. You can keep the Catch-all beside them: named-hostname Services win, and the Catch-all receives every other admitted hostname, for example a reverse proxy that serves its own TLS while `media.example.com` goes to its own Terminate-mode Service. A Catch-all Service always passes TLS through, because Terminate mode needs the hostnames it terminates. The Relay hostname must not appear in any `[[tunnel]]` `visitor-hostnames`.

If the Relay uses `runewarp relay cert` or a private CA, copy its certificate to the Endpoint host and add `ca-file` at the top of the Endpoint config, above any `[[service]]`:

```toml
relays = ["relay.example.com"]
ca-file = "relay.crt"

[[service]]
name = "default"
visitor-hostnames = ["*"]
backend = "tcp://127.0.0.1:8443"
```

Relative paths in a config file resolve against that file's directory, so this reads `~/.config/runewarp/relay.crt`.

For fanout, list up to 256 Relay addresses in `relays`; the Endpoint keeps a Tunnel connection to each. For wildcard hostnames, multiple Tunnels, and every key, see the [configuration reference](configuration.md).

### 4. Start the Relay and the Endpoint

```bash
# On the Relay host
runewarp relay

# On the Endpoint host
runewarp run
```

To run either role as a system service, see [Run under a service manager](#run-under-a-service-manager). `runewarp relay` uses `relay.toml` and `runewarp run` uses `config.toml` when it exists; without one, each starts from [flags and the environment](#settings-from-flags-and-the-environment) alone. When one shared `relay.toml` serves several Relay hosts, `runewarp relay --hostname <HOSTNAME>` or `RUNEWARP_RELAY_HOSTNAME` sets the hostname per process.

The Endpoint logs `endpoint ready: relay-address=relay.example.com:443` once its first Tunnel connection is up.

### 5. Verify traffic

```bash
curl https://app.example.com/
```

Under TLS passthrough, the backend's own certificate appears. In Terminate mode, the Endpoint's Service certificate appears and the backend receives plaintext. If nothing answers, see [Troubleshooting](#troubleshooting).

## Managed mode: connect to a Control

In Managed mode, the Endpoint opens a Managed session to a Control server. Control tells the Endpoint which Relays to dial and tells those Relays which Public hostnames your identity may serve. Your Services and backends stay on your Endpoint, in `--service` flags or your local `config.toml`, and Control never sees Visitor traffic.

### What you need from your Control operator

Give them your Endpoint fingerprint (`runewarp identity show`). Get back:

- the **Control address**, `hostname` or `hostname:port` (HTTPS, port 443 by default)
- confirmation that your fingerprint is enrolled
- the Public hostnames assigned to you, already pointed at their Relays
- the CA certificate for Control, only if Control does not use a publicly trusted certificate

The Endpoint needs outbound TCP to Control (the port in `control`, 443 by default) and outbound UDP to each assigned Relay (443 unless Control assigns another port). It needs no inbound ports.

### Configure the Endpoint

Create the identity first ([above](#create-the-endpoint-identity)), then write `~/.config/runewarp/config.toml` (starter: [`examples/managed-endpoint.toml`](../examples/managed-endpoint.toml)):

```toml
control = "control.example.com"

[[service]]
name = "default"
visitor-hostnames = ["*"]
backend = "tcp://127.0.0.1:8443"
```

`control` replaces `relays`; a config cannot set both. This example requires [local routing](managed.md#endpoint-input) from Control. Assignment-only routing refuses all new Visitors, even with local matches. Under local routing a `[[service]]` with `visitor-hostnames = ["*"]` is the Catch-all Service: it forwards every hostname Control assigns that no other Service lists to one backend. To split hostnames across backends, list the assigned hostnames in each `[[service]]`'s `visitor-hostnames`, with or without a Catch-all beside them. Without a Catch-all, a Visitor for an assigned hostname that matches no Service gets a TLS `unrecognized_name` alert.

### Trust for Control and Relays

Without `ca-file`, the Endpoint checks Control and every Relay against the system trust store. Setting `ca-file` switches to **Exclusive CA trust**: only certificates in that PEM bundle are trusted, for Control and for every Relay the Endpoint dials. If Control uses a private CA while the Relays use public certificates (such as Let's Encrypt), the bundle must hold both the private CA and the public roots the Relays chain to, or every Tunnel connection fails. Concatenate the PEM files into one bundle.

### Start and verify

```bash
runewarp run
```

The Endpoint dials no Relay until Control sends its first assignment. Watch for:

- `managed session snapshot received: role=endpoint` and `managed session revision applied` as Control delivers the assignment (`managed session reconnecting` repeats while Control is unreachable)
- `endpoint assignment convergence: status=converged` once every assigned Relay has a Tunnel connection (`partially-converged` means some are still connecting)

Then check an assigned Public hostname:

```bash
curl https://app.example.com/
```

## Reach a peer

Two Endpoints can reach each other's private Services through a Relay without a Public hostname. Say `home` runs SSH and a game server, and `laptop` wants both.

1. **Keys.** Run [`runewarp identity init`](#create-the-endpoint-identity) on each new Endpoint or `runewarp identity show` for an existing key. Note both fingerprints.
2. **Relay.** Grant `laptop` as a caller on `home`'s Tunnel, with `allow-peers` in `relay.toml` or `--tunnel "$HOME_KEY,allow-peers=$LAPTOP_KEY"`, and reload the Relay. In Managed mode, ask the Control operator to add the grant. `laptop` needs no Tunnel of its own to call.
3. **Host.** On `home`, name the caller in `[peers]` and give each Service a `name` and its own `allow-peers`, as in [Peers and Forwards](configuration.md#peers-and-forwards). Reload `home`.
4. **Caller.** On `laptop`, compare `home`'s `rw1` fingerprint out of band (`runewarp identity show`) and pin it in `[peers]` (for one-shot `runewarp connect` in Managed mode, Control's directory can also supply the name if you trust Control for it), then either open one connection on demand:

   ```bash
   ssh -o ProxyCommand='runewarp connect home/ssh' me@home
   ```

   or run a Forward that keeps listening:

   ```bash
   runewarp run --relays relay.example.com --peer home=rw1... \
     --forward 'tcp://localhost:2222=home/ssh' \
     --forward 'tcp://localhost:7777,udp://localhost:7777=home/game'
   ssh -p 2222 me@localhost
   ```

`runewarp connect` reads the same `config.toml` as `run`, ignores its Services, Forwards, ACME and metrics, binds nothing, and exits when the connection ends. Its stdout carries only the connection's bytes and its log goes to stderr, defaulting to `log-level = "error"` so normal connections and SSH `ProxyCommand` disconnects stay quiet unless `config.toml`, `RUNEWARP_LOG_LEVEL` or `--log-level` sets another level. Each direction ends on its own: closing stdin still lets the peer finish answering, and the process exits once both directions are done. It exits `0` only then, and nonzero with the reason on stderr when the peer is unknown, the peer refuses the Service, or no Relay works. A signal also stops it with a nonzero exit status and logs the interruption at `info`. In Managed mode it first waits up to 60 seconds for Control's input. It tries the Relay addresses in the order you or Control gave, one at a time, and stops at the first that works, all within five seconds. An Endpoint that both hosts Services and runs Forwards does both over the same Tunnel connections with one key.

Things to know:

- **Two grants.** The Relay's `allow-peers` lets the caller reach the host at all. Each Service's `allow-peers` decides which callers reach that Service, using exact `rw1` keys, local `[peers]` pins, or explicit `["*"]` to admit every present and future caller the Relay authorizes without reloading the host (omitting `allow-peers` disables peer ingress and `[]` denies all). A caller granted on the Relay but not by the Service gets `the peer refused the Service`, and the backend never sees a byte. An unknown, denied or offline host all look the same from the caller.
- **Exact keys and manual pinning.** A name in `[peers]` pins one exact key. Persistent TCP and UDP Forwards resolve only literal `rw1` keys and local `[peers]` pins in both Static and Managed mode, never Control's directory, across reloads and restarts. Control's directory applies only to one-shot `runewarp connect` calls, where local `[peers]` pins still win. Compare the remote Endpoint's fingerprint out of band before pinning it in `[peers]`. Removing a local pin stops its Forwards at once and retires old links until you rebind the name locally; changing a name's key closes old links before any new connection uses the new key.
- **Loopback listeners.** `localhost` and an omitted host bind both `127.0.0.1` and `[::1]`. Binding another address logs a warning: anyone who reaches that listener uses your Endpoint's rights.
- **UDP.** A UDP Forward keeps one flow per source address and port and drops it after 60 seconds of silence. Its first message goes out 5 ms after the flow's setup, without waiting for the peer to confirm the flow. If the message still overtakes that setup on the way, the peer drops it, so the application must tolerate losing a first message, as UDP applications generally do. Messages sent before the flow is ready also drop. Nothing is replayed.
- **Path size.** A link needs each Tunnel connection on its way to carry a 1,251-byte datagram payload whole: a 1,200-byte UDP message inside the link's own QUIC, padded to 1,247 bytes, plus up to 4 bytes of context. See [Path sizes](#path-sizes) for the outer path this takes. On a minimum 1,280-byte IPv6 path, peer links (even SSH-only ones) fail with `too_small` or a timeout while Visitor TCP over the same Tunnel connection keeps working. A link that loses that size later stops taking new flows at once and is retired within about eleven seconds unless the size comes back. See [Size checks](protocol.md#size-checks).
- **Loss of a Relay.** A flow lives on one link through one Relay. If that Relay goes away, its flows end, and the next connection uses another Relay. Nothing is replayed. A gracefully stopping Relay refuses new links. An existing link can still carry new flows until its Endpoints learn of the drain. One that is killed or cut off says nothing: connections through a second Relay were answered again after 9 to 13 seconds in our measurements, and after up to 23 with 1% loss. Without a second Relay, and for Visitors on that Relay, it takes over a minute if the Relay stays away, because an Endpoint only gives up a silent Tunnel connection after 60 seconds. A Relay that restarts at the same address [tells its Endpoints sooner](protocol.md#relay-restart).
- **Long and lossy paths.** Setting up a link takes several round trips. `connect` took about 0.6 seconds with 20 ms to the Relay and back on each side, and 4 to 5 seconds with 200 ms and 1% loss, where 8 of 20 calls missed the five-second limit. A Forward keeps its link, so only its first connection waits. Loss also limits one connection's throughput: to about 1 Mbit/s at 1% loss and 40 ms.

### Path sizes

Peer links work only where every packet of the Tunnel connection can be this large, IP header included, between each Endpoint and the Relay and in both directions:

| IP version to the Relay | Smallest packet size that carries links |
| --- | --- |
| IPv4 | 1,321 bytes |
| IPv6 | 1,341 bytes |

An ordinary 1,500-byte path and PPPoE's 1,492 have room. A VPN or tunnel that lowers the MTU to 1,280 does not. There `connect` fails with `the path to the peer does not carry packets large enough` after its five seconds, while Visitors still work. These sizes are [measured](research/forward-cutover-paths.md#path-sizes), not guaranteed, so leave some room above them when you choose a tunnel's MTU.

## Terminate TLS on the Endpoint

Skip this when every backend terminates its own TLS. If a backend speaks plain HTTP or TCP, set `visitor-tls = "terminate"` on its Service. The Endpoint then terminates Visitor TLS and sends plaintext to the backend, with no HTTP forwarding headers. Terminate-mode Services must list their `visitor-hostnames`, so a Catch-all Service can't terminate.

Choose a certificate source per Service; one Endpoint can mix both:

| Source | When to use it | What to do |
| --- | --- | --- |
| Endpoint ACME | Publicly routable Public hostnames | Add `[acme]` at the root of `config.toml`, or run `runewarp run --acme`. Services without their own files use it |
| Per-Service files | Private deployments, your own certificates, or [wildcard hostnames](configuration.md#wildcard-public-hostnames) | Set `cert-file` and `key-file` on that Terminate-mode Service |

```toml
[[service]]
name = "admin"
visitor-hostnames = ["admin.example.com"]
backend = "tcp://127.0.0.1:8080"
visitor-tls = "terminate"
cert-file = "admin.example.com.crt"
key-file = "admin.example.com.key"
```

The same Service from a flag, with paths relative to the working directory:

```bash
runewarp run --relays relay.example.com \
  --service admin.example.com=tcp://127.0.0.1:8080,name=admin,visitor-tls=terminate,cert-file=admin.example.com.crt,key-file=admin.example.com.key
```

A Terminate-mode Service with neither its own files nor `[acme]` fails validation, and the error names both fixes. With `[acme]` set but every Terminate-mode Service using its own files, the Endpoint logs a warning and runs no ACME.

Endpoint ACME does not block startup. Until a hostname has a certificate, its TLS handshake fails, with no fallback to passthrough. Each such hostname must be authorized on the Relay, resolve to it, and be reachable on TCP 443 for TLS-ALPN-01.

Endpoint ACME registers an account with the CA (Let's Encrypt by default), which accepts its terms of service, such as the [Let's Encrypt Subscriber Agreement](https://letsencrypt.org/repository/). A publicly trusted CA publishes every issued hostname to public Certificate Transparency logs, so give hostnames you want to keep private their own files instead. `email` is optional: without it the account has no contact, and the CA can't email you about it. Changing `email` or `directory` later registers a new account. See [ACME](configuration.md#acme-acme) for every key.

### Private Service certificates

Runewarp does not issue Service certificates. For private ones, use a local CA tool and give Visitors that tool's CA certificate. With `mkcert`:

```bash
mkcert -cert-file app.crt -key-file app.key app.example.com
# Visitors trust: "$(mkcert -CAROOT)/rootCA.pem"
```

With `step` (`step-cli`), whose leaves default to 24 hours unless `--not-after` is set:

```bash
step certificate create "Private CA" ca.crt ca.key --profile root-ca --no-password --insecure
step certificate create app.example.com app.crt app.key --profile leaf --ca ca.crt --ca-key ca.key --no-password --insecure --not-after 2160h
# Visitors trust ca.crt
```

Point the Service's `cert-file` and `key-file` at `app.crt` and `app.key`.

## IPv6 and no-domain deployments

A Relay listens on both `0.0.0.0:443` and `[::]:443` by default, skipping the implicit `[::]:443` with a warning on IPv4-only hosts. An Endpoint resolves every `A` and `AAAA` record for each Relay hostname and races QUIC handshakes across address families. You can run a Relay on an IPv6-only host, and you can deploy without buying a domain.

### IPv6-only reach

IPv4-only Visitors and IPv4-only Endpoints cannot reach an IPv6-only Relay. If any Visitor or Endpoint sits on an IPv4-only network, run the Relay on a dual-stack host or place an IPv4 ingress in front of it that forwards both TCP 443 for Visitors and ACME and UDP 443 for Endpoint Tunnel connections.

NAT64 does not help here. NAT64 lets IPv6-only clients reach IPv4 servers, which is the wrong direction for IPv4-only Visitors or Endpoints trying to reach an IPv6-only Relay.

### Relay ACME reachability

Every address family advertised in DNS for the Relay hostname must reach the Relay on TCP 443 for reliable Relay ACME validation. The same applies to each Public hostname that uses Endpoint ACME. Let's Encrypt prefers IPv6 when an `AAAA` record exists, so a stale `AAAA` record or a firewall blocking inbound TCP 443 over IPv6 can break TLS-ALPN-01 validation even while IPv4 works.

Every IPv6 listener in Runewarp sets `IPV6_V6ONLY` on every OS, so a lone `[::]:443` accepts IPv6 only. On a dual-stack host that sets custom listeners, list both the IPv4 and IPv6 addresses in `visitor-listeners` and `tunnel-listeners`.

### AAAA-only Relay

On an IPv6-only host at `2001:db8::10`:

1. Create an `AAAA` record for the Relay hostname `relay.example.com` pointing to `2001:db8::10`, with no `A` record. Point each Public hostname such as `app.example.com` at `relay.example.com` with a `CNAME`, or with an `AAAA` record to `2001:db8::10`.
2. Allow inbound IPv6 TCP 443 and UDP 443 on the host firewall.
3. Configure `~/.config/runewarp/relay.toml` with explicit IPv6 listeners so the Relay binds IPv6 only and stops startup if IPv6 cannot bind:

   ```toml
   hostname = "relay.example.com"
   visitor-listeners = ["[::]:443"]
   tunnel-listeners = ["[::]:443"]

   [acme]

   [[tunnel]]
   visitor-hostnames = ["app.example.com"]
   allow-hosts = ["<your rw1 Endpoint fingerprint>"]
   ```

4. Start the Relay with `runewarp relay`, then start the Endpoint on an IPv6-capable host:

   ```bash
   runewarp run --relays relay.example.com --acme \
     --service app.example.com=tcp://127.0.0.1:8080,name=app,visitor-tls=terminate
   ```

### No purchased domain with deSEC

If you already hold a `<name>.dedyn.io` zone at [deSEC](https://desec.io/), you can run Runewarp without buying a domain. deSEC has suspended new `.dedyn.io` registrations until further notice; if you do not have an existing zone, use [Account-free setup with `sslip.io`](#account-free-setup-with-sslipio) below or bring your own domain. `dedyn.io` is on the Public Suffix List, so Let's Encrypt gives your `<name>.dedyn.io` zone its own rate limit instead of sharing one across all `dedyn.io` users. Both Relay ACME and Endpoint ACME work under that limit.

Runewarp forbids using the Relay `hostname` as a Public hostname in `[[tunnel]]`, so keep the Relay and your Services on separate names under your zone, such as `relay.myhome.dedyn.io` and `app.myhome.dedyn.io`:

1. Open your existing `<name>.dedyn.io` zone in deSEC, such as `myhome.dedyn.io`.
2. Add an `AAAA` record for `relay.myhome.dedyn.io` pointing to the Relay host's IPv6 address, plus an `A` record if the Relay is dual-stack.
3. Add a `CNAME` record for `app.myhome.dedyn.io` pointing to `relay.myhome.dedyn.io.`.
4. Write `~/.config/runewarp/relay.toml` on the Relay host. On an IPv6-only host, add `visitor-listeners = ["[::]:443"]` and `tunnel-listeners = ["[::]:443"]`:

   ```toml
   hostname = "relay.myhome.dedyn.io"

   [acme]

   [[tunnel]]
   visitor-hostnames = ["app.myhome.dedyn.io"]
   allow-hosts = ["<your rw1 Endpoint fingerprint>"]
   ```

5. Start the Relay with `runewarp relay`, then start the Endpoint:

   ```bash
   runewarp run --relays relay.myhome.dedyn.io --acme \
     --service app.myhome.dedyn.io=tcp://127.0.0.1:8080,name=app,visitor-tls=terminate
   ```

### Account-free setup with `sslip.io`

To test Runewarp without creating a DNS account, use [sslip.io](https://sslip.io/), which resolves any hostname containing an IP address directly to that IP:

- For IPv6, replace each `:` with `-` so `::` becomes `--`, and never use dots in the address label. If the address ends in `::`, spell out the trailing zero before substituting so the label does not end in a hyphen, such as `2001-db8--0.sslip.io` for `2001:db8::`. `2001:db8::10` becomes `2001-db8--10.sslip.io`, and you can prepend distinct labels such as `relay.2001-db8--10.sslip.io` and `app.2001-db8--10.sslip.io`.
- For IPv4, use dashes or dots, such as `relay.203-0-113-10.sslip.io` and `app.203-0-113-10.sslip.io`.

`sslip.io` is not on the Public Suffix List, so all `sslip.io` users share one suffix-wide Let's Encrypt rate-limit pool. Public ACME issuance on `sslip.io` fails unpredictably whenever other users exhaust that pool. Keep Let's Encrypt out of the Relay link by using a self-signed Relay certificate and Endpoint `ca-file`:

1. On the Relay host, generate a self-signed certificate for the Relay's `sslip.io` hostname:

   ```bash
   runewarp relay cert --hostname relay.2001-db8--10.sslip.io
   ```

   This writes `relay.crt` and `relay.key` in the data directory, `~/.local/share/runewarp/` by default, and prints their paths. Copy the printed `relay.crt` to the Endpoint host.

2. Write `~/.config/runewarp/relay.toml` without `[acme]`, so the Relay loads the default `relay.crt` and `relay.key`. Keep the explicit IPv6-only `visitor-listeners` and `tunnel-listeners` lines only on an IPv6-only host; omit them on dual-stack or IPv4-only hosts to use the defaults:

   ```toml
   hostname = "relay.2001-db8--10.sslip.io"
   visitor-listeners = ["[::]:443"]
   tunnel-listeners = ["[::]:443"]

   [[tunnel]]
   visitor-hostnames = ["app.2001-db8--10.sslip.io"]
   allow-hosts = ["<your rw1 Endpoint fingerprint>"]
   ```

3. Start the Relay with `runewarp relay`. On the Endpoint host, pass `--ca-file relay.crt` so the Endpoint trusts the self-signed Relay certificate. For the Service itself, use TLS passthrough (the default) or private Service certificate files from [Private Service certificates](#private-service-certificates) to avoid public ACME on `sslip.io`:

   ```bash
   # Terminate mode with private Service certificate files
   runewarp run --relays relay.2001-db8--10.sslip.io --ca-file relay.crt \
     --service app.2001-db8--10.sslip.io=tcp://127.0.0.1:8080,name=app,visitor-tls=terminate,cert-file=app.crt,key-file=app.key

   # Or TLS passthrough to a backend that serves its own TLS
   runewarp run --relays relay.2001-db8--10.sslip.io --ca-file relay.crt \
     --service app.2001-db8--10.sslip.io=tcp://127.0.0.1:8443,name=app
   ```

   If you pass `--acme` for a Terminate-mode Service on `sslip.io`, it draws from the same shared `sslip.io` Let's Encrypt rate-limit pool; use an existing `dedyn.io` zone or your own domain for reliable public ACME.

## Services from flags

`--service` creates a Service from the command line, so a single `runewarp run` needs no `config.toml`. Repeat it for more Services:

```bash
runewarp run --relays relay-a.example.com,relay-b.example.com --acme \
  --service jellyfin.example.com=tcp://127.0.0.1:8096,name=jellyfin,visitor-tls=terminate \
  --service nas.example.com,files.example.com=tcp://127.0.0.1:5001,name=nas,visitor-tcp-proxy-protocol=v2 \
  --service 'tcp://127.0.0.1:22,name=ssh,allow-peers=laptop' \
  --service 'tcp://127.0.0.1:7777,udp://127.0.0.1:7777,name=game,allow-peers=*'

# Managed
runewarp run --control control.example.com --service '*=tcp://127.0.0.1:8443,name=default'
```

Each value is `HOST[,HOST...]=TARGET[,TARGET][,key=value...]`, with commas as the only separator:

- Hostnames (`visitor-hostnames`) come before `=`, and the target after it: `tcp://HOST:PORT`, plus `udp://HOST:PORT` for a Service peers use. Bracket IPv6 literals: `tcp://[::1]:8443`.
- An item starting with a URL has no local Visitor hostnames. Use `tcp://127.0.0.1:22,name=ssh,allow-peers=laptop` for peers or `tcp://127.0.0.1:8443,name=web,managed-hostnames=true` to opt into hostname assignment on a Managed Endpoint. The opt-in reports the Service name to Control on hosting sessions. A [hostname assignment](managed.md#endpoint-input) with `supplied` passes TLS through to that backend by default, or terminates TLS on the Endpoint when the Service sets `visitor-tls=terminate,cert-file=...,key-file=...` with matching SANs.
- Options follow the target as `,key=value`, named after `[[service]]` keys: `name` (required on every Service, unique 1-63 lowercase ASCII letters, digits or interior hyphens, independent of `allow-peers`), `allow-peers` (keys, `[peers]` names, or `*` alone; `allow-peers=` is an empty list), `managed-hostnames` (`true` or `false`, default `false`), `visitor-tls` (`passthrough`, the default, or `terminate`), `visitor-tcp-proxy-protocol`, `cert-file`, and `key-file`. Paths resolve against the working directory.
- A piece without `=` continues the list before it, so `a.example.com,b.example.com=…` lists two hostnames. A piece after an option that takes one value is an error.
- Values cannot contain `,`, `=`, or whitespace; put such paths in `config.toml`. `?`, `&`, braces, quotes, and other shell metacharacters are not accepted, so values other than wildcards need no quoting.
- `*=TARGET,name=NAME` is the Catch-all Service, which always passes TLS through. At most one item may use `*`; items with explicit hostnames win over it. A bare target without `=` is an error: write `*=` for a Catch-all.
- Quote `*` and wildcard hostnames so the shell doesn't expand them: `--service '*=tcp://127.0.0.1:8443,name=default'`, `--service '*.preview.example.com=tcp://127.0.0.1:8443,name=preview'`. Quote the whole item when it has `allow-peers=*`.

`--service` replaces every `[[service]]` in the selected `config.toml` and logs `endpoint config: --service replaces the config file's service list` at startup. Without a config file, `runewarp run` needs `relays`, `control`, or an enrolled installation binding (`$XDG_STATE_HOME/runewarp/installation/binding.json`), starts idle with a warning when no Services or Forwards are configured, and trusts system roots unless `ca-file` is set; with explicit `relays` or `control` it creates a missing default identity key on first start, while enrolled operation refuses a missing or mismatched key without creating one.

`RUNEWARP_SERVICES` holds the same items separated by spaces or newlines, so a Compose block scalar lists one Service per line. It replaces the file's Services the same way, and any `--service` flag replaces it:

```bash
RUNEWARP_RELAYS=relay.example.com RUNEWARP_ACME=true \
  RUNEWARP_SERVICES='jellyfin.example.com=tcp://127.0.0.1:8096,name=jellyfin,visitor-tls=terminate nas.example.com=tcp://127.0.0.1:5001,name=nas' \
  runewarp run
```

## Forwards and peers from flags

`--forward` adds a Forward and `--peer` names a key, so a caller needs no `config.toml` either:

```bash
runewarp run --relays relay.example.com --peer home=rw1... \
  --forward 'tcp://localhost:2222=home/ssh' \
  --forward 'tcp://localhost:7777,udp://localhost:7777=home/game'
```

- `--forward` takes `LISTEN[,LISTEN]=PEER/SERVICE`: one `tcp://` listener, one `udp://` listener or one of each, then the target. A target may name a key instead of a peer name: `rw1.../ssh`.
- `--forward` items, or else `RUNEWARP_FORWARDS` items, replace every `[[forward]]` in the file, like `--service`.
- `--peer` takes `NAME=KEY` and is repeatable. `RUNEWARP_PEERS` takes the same items separated by spaces or newlines. They replace only the names they give and keep the file's other `[peers]` entries. When `RUNEWARP_PEERS` supplied any, the startup log says so, without their names or keys.
- `runewarp connect` accepts `--peer`, but refuses `--forward` and `--service`.

## Tunnels from flags

`--tunnel` authorizes a Tunnel from the command line, so a Static Relay needs no `relay.toml` when `hostname` and a certificate source come from flags or the environment too. Repeat it for more Tunnels:

```bash
# Endpoint fingerprints from `runewarp identity show`
HOME_LAB=rw1faak...
CI_A=rw1nsqs...
CI_B=rw1ufxa...
runewarp relay --hostname relay.example.com --acme \
  --http-redirect-listeners 0.0.0.0:80 \
  --tunnel "jellyfin.example.com,nas.example.com=$HOME_LAB,visitor-networks=203.0.113.0/24,2001:db8::/32" \
  --tunnel "*.preview.example.com=$CI_A,$CI_B,http-redirect=false"
```

Each value is `HOST[,HOST...]=IDENTITY[,IDENTITY...][,key=value...]`, in the same comma-only grammar as `--service`. An item that starts with a key admits peers only, has no hostnames and needs `allow-peers`: `--tunnel "$HOME_LAB,allow-peers=$LAPTOP"`.

- Public hostnames (`visitor-hostnames`) come before `=`, and the authorized Endpoint identities (`allow-hosts`, from `runewarp identity show`) after it. A piece without `=` continues the list before it. Neither side accepts `*`: a Tunnel names every hostname and identity it grants.
- Options follow as `,key=value`, named after `[[tunnel]]` keys: `allow-peers=KEY[,KEY...]` (`allow-peers=` is an empty list that denies every caller), `http-redirect=true` or `false`, and `visitor-networks=CIDR[,CIDR...]` (omitted allows every source; `visitor-networks=` with an empty value means `[]` and refuses every Visitor). A piece after `http-redirect` or after an empty `visitor-networks=` is an error.
- Quote wildcard hostnames so the shell doesn't expand them; double quotes also let the shell fill in fingerprints from variables, as above. Values cannot contain `,`, `=`, whitespace, or shell metacharacters.

`RUNEWARP_RELAY_TUNNELS` holds the same items separated by spaces or newlines. `--tunnel` beats `RUNEWARP_RELAY_TUNNELS`, which beats the file. Either replaces every `[[tunnel]]` in the selected `relay.toml` and logs `relay config: --tunnel replaces the config file's tunnel list` (or names the variable). Without `relay.toml`, `runewarp relay` needs `hostname`, a certificate (`--acme`, or `cert-file` and `key-file` at their flags or default paths), and, in Static mode, at least one Tunnel.

## Settings from flags and the environment

Every other `config.toml` and `relay.toml` key has a flag named after it and an environment variable: `--log-level` and `RUNEWARP_LOG_LEVEL` for the Endpoint, `--hostname` and `RUNEWARP_RELAY_HOSTNAME` for the Relay. A flag beats its variable, which beats the file. This suits containers and service managers that pass settings as environment:

```bash
RUNEWARP_RELAYS=relay.example.com RUNEWARP_ACME=true RUNEWARP_ACME_EMAIL=admin@example.com \
  runewarp run --service app.example.com=tcp://127.0.0.1:8080,name=app,visitor-tls=terminate
```

Startup logs which keys came from the environment, by name only, and which config file keys they override. A misspelt `RUNEWARP_*` variable logs a warning with a suggestion instead of silently doing nothing. Paths in flags and variables resolve against the working directory, which is `/` under systemd unless `WorkingDirectory=` is set. See [Flags and environment variables](configuration.md#flags-and-environment-variables) for the full rules and the [key reference](configuration.md#key-reference) for every name.

## Run in Docker

The `runewarp/runewarp` image runs `runewarp` as its entrypoint under a non-root user, with no shell. Configure it entirely through environment variables, and mount persistent data and state directories so restarts keep the identity key and ACME account and certificates. Run as your own user so the container can read the `0600` key. A Compose file for an Endpoint:

```yaml
services:
  endpoint:
    image: runewarp/runewarp:0.3
    command: ["run"]
    restart: unless-stopped
    network_mode: host
    user: "1000:1000" # your `id -u`:`id -g`
    environment:
      XDG_DATA_HOME: /data
      XDG_STATE_HOME: /state
      RUNEWARP_RELAYS: relay.example.com
      RUNEWARP_ACME: "true"
      RUNEWARP_SERVICES: |
        jellyfin.example.com=tcp://127.0.0.1:8096,name=jellyfin,visitor-tls=terminate
        nas.example.com=tcp://127.0.0.1:5001,name=nas
    volumes:
      - ~/.local/share/runewarp:/data/runewarp # identity key
      - ~/.local/state/runewarp:/state/runewarp # ACME account and certificates
```

`runewarp run` and the `RUNEWARP_*` variables need an image newer than `0.3`, whose CLI still has `runewarp serve` and reads only `RUNEWARP_RELAY_HOSTNAME` from the environment. Until the next release, use an image built from `main` (`runewarp/runewarp:<12-character commit>`).

Create both host directories first (`mkdir -p ~/.local/share/runewarp ~/.local/state/runewarp`) so Docker doesn't create them owned by root. On first start `run` creates the identity key in the data volume and logs its fingerprint; to print it before the Relay authorizes it, run `docker compose run --rm endpoint identity init`. Follow logs with `docker compose logs -f endpoint`.

On Linux, `network_mode: host` lets the container reach a backend on `127.0.0.1` unchanged. Elsewhere, `127.0.0.1` inside the container is the container itself: drop `network_mode` and target a container on the same Compose network (`tcp://<service>:8443`), or on Docker Desktop `tcp://host.docker.internal:8443`.

Services from `RUNEWARP_SERVICES` are fixed at container start. To edit Services without a restart, keep them in a `config.toml` in a mounted directory (for example `/config/runewarp`, with `XDG_CONFIG_HOME=/config`) and drop `RUNEWARP_SERVICES`; `docker kill -s HUP` then [reloads](#reload-the-endpoint-config) it. Mount the directory, not the file.

A Relay container works the same way with `command: ["relay"]`, `RUNEWARP_RELAY_HOSTNAME`, `RUNEWARP_RELAY_ACME` and `RUNEWARP_RELAY_TUNNELS`, a state volume for its ACME certificate, a data volume for its [transport keys](security.md#relay-transport-keys), and TCP 443 and UDP 443 published (`443:443/tcp` and `443:443/udp`). The Relay must be able to write to the data volume on first start. The same variables work with `docker run -e`, or with `--env-file` for a list of Services; a config file mounted at `/config/runewarp` with `XDG_CONFIG_HOME=/config` still works too; mount the directory so `docker kill -s HUP` can [reload](#reload-the-relay-config) edits to `relay.toml`. Tunnels from environment variables are fixed at container start.

## Run under a service manager

The `.deb`, `.rpm` and AUR packages install `runewarp-endpoint.service` and `runewarp-relay.service`, disabled. They read `/etc/runewarp/config.toml` and `/etc/runewarp/relay.toml`, run as an unprivileged dynamic user, and take private keys as systemd credentials. The [service-manager guide](service-manager.md) covers setup per role, overrides, upgrades and removal. On macOS, `brew services start runewarp` runs the Endpoint at login instead; see [macOS with Homebrew](service-manager.md#macos-with-homebrew).

## Run a Managed Relay

Most operators of a Managed Endpoint never run a Relay. This section is for running Relays under your own Control.

A Managed Relay sets root `control` in `relay.toml` instead of `[[tunnel]]` (starter: [`examples/managed-relay.toml`](../examples/managed-relay.toml)) and authenticates to Control with its own identity key, separate from any Endpoint key on the same host. It reads `identity-key` from `relay.toml` (or `--identity-key`, or `RUNEWARP_RELAY_IDENTITY_KEY`), or `$XDG_DATA_HOME/runewarp/relay-identity.key` when none sets it. A missing default key is created on first start, and its fingerprint logged as `relay identity key created at ...: rw1...`; a missing explicit path is an error.

There is no `relay identity` command. `runewarp identity` without `--identity-key` manages the Endpoint key, so pass the Relay key path explicitly to print or create it before the first start:

```bash
runewarp identity init --identity-key ~/.local/share/runewarp/relay-identity.key
runewarp identity show --identity-key ~/.local/share/runewarp/relay-identity.key
```

Register that fingerprint with Control. To rotate without an outage, follow [Rotate the identity](#rotate-the-identity) with the Relay key path: create the new key at `relay-identity.key.new`, have Control accept its fingerprint, then move it into place. `runewarp identity rotate --identity-key <path>` replaces the key in one step, and the Relay fails to reconnect until Control accepts the new fingerprint. The Relay still needs its own certificate, as in [Static mode](#2-choose-the-relay-certificate). Control implementers should read [`managed.md`](managed.md).

## Evaluate with the Docker example

The repository ships a tested local topology (one Relay, one Endpoint, and a Caddy backend) under [`examples/docker/`](../examples/docker/):

```bash
git clone https://github.com/runewarp/runewarp.git
cd runewarp
./scripts/docker-example smoke
```

See [`examples/docker/README.md`](../examples/docker/README.md) for the walkthrough and reset flow.

## Metrics and traces

Set `metrics-listeners` in `relay.toml` or `config.toml` to serve Prometheus metrics on `GET /metrics`. The [metrics reference](metrics.md) lists every series.

Set root `otlp-traces-endpoint` to export spans to an OTLP/HTTP collector, and `trace-sample-ratio` to export fewer. The [traces reference](traces.md) lists every span.

## Runtime logs

At the default `log-level = "info"`, Runewarp logs startup, readiness, Tunnel connection lifecycle, warnings, and errors to stderr. `log-level = "debug"` adds Visitor routing and connection failure detail.

Set `log-format = "json"`, or pass `--log-format json` to `run` or `relay`, to emit one JSON object per line, such as `{"timestamp":"2026-01-01T00:00:00.000000Z","level":"INFO","message":"relay runtime started: relay-generation=<uuid>"}`. See the [configuration reference](configuration.md#shared-root-keys-configtoml-and-relaytoml).

Log lines start with `endpoint ` or `relay `, and most carry `key=value` fields.

Endpoint lines to know:

- `endpoint Service: <hostnames> -> tcp://<addr> (<passthrough|terminate>)` or `endpoint Service: Catch-all -> tcp://<addr> (passthrough)`: the route and TLS mode of each Visitor-facing Service at startup
- `endpoint peers: services=<n> forwards=<n>` counts Services offered to peers and configured Forwards without listing private names, keys or addresses
- `endpoint ready: relay-address=<addr>`: Static mode's first Tunnel connection is up
- `managed session waiting: role=endpoint` and `managed session reconnecting: role=endpoint next-retry-delay=<delay>`: Managed mode waiting for Control or retrying with bounded backoff while offline or unreachable
- `endpoint assignment idle: assigned-relays=0`: Managed Endpoint admitted by Control with no assigned Relays
- `endpoint assignment convergence: status=<unconverged|partially-converged|converged>`: Managed mode's progress toward a Tunnel connection to every assigned Relay
- `endpoint tunnel candidate starting|joined|rejected ...` and `endpoint tunnel handed over: relay-address=<addr>`: replacement connections during Relay restarts or upgrades
- `endpoint stream handlers saturated: active-work=<n> limit=<n>` / `endpoint stream handlers recovered`: the Endpoint is at its concurrent Visitor limit
- `endpoint metrics listener enabled: bind-address=<addr>` and `endpoint trace export enabled: endpoint=<url> sample-ratio=<ratio>`
- certificate diagnostics (separate from routing and external reachability): `endpoint certificate ready: public-hostname=<hostname> source=<supplied|acme> ...`, `endpoint certificate expired: public-hostname=<hostname> source=<supplied|acme> ...`, `endpoint certificate error: public-hostname=<hostname> source=<supplied|acme> ...`, `endpoint acme paused: public-hostname=<hostname> reason=<reason>`, and `endpoint acme fenced: public-hostname=<hostname> reason=<reason>`
- config reload: `endpoint config reload: outcome=applied services-added=<n> services-removed=<n> services-changed=<n> certificates-replaced=<n> relays-added=<n> relays-removed=<n> acme-hostnames-added=<n> acme-hostnames-removed=<n>` and `outcome=unchanged` at INFO; `outcome=rejected: <reason>` at WARN; `endpoint acme removed: public-hostname=<hostname>` at INFO when a reload stops a hostname's ACME renewal

Relay lines to know:

- startup and listeners: `relay runtime started: relay-generation=<uuid>`, `relay visitor listener ready: bind-address=<addr>`, `relay tunnel listener ready: bind-address=<addr>`, `relay readiness listener enabled: bind-address=<addr> kind=tcp-probe-only`, `relay readiness gained`, `relay readiness lost`, `relay drain started`, `relay metrics listener enabled: bind-address=<addr>`, `relay trace export enabled: endpoint=<url> sample-ratio=<ratio>`
- Tunnel connections: `accepted` and `closed` at INFO; `unauthorized`, `failed`, and `dropped` at WARN. All but `failed` carry `endpoint-identity=<fingerprint>`; `failed` means the handshake broke before an identity was known
- admission: `relay admission saturated: scope=<scope> active-work=<n> limit=<n>` / `relay admission recovered: scope=<scope>`. The `pending-stream-open-per-tunnel` warning reports the count and limit at refusal without identifying the Tunnel. This aggregate scope has no recovery line because a successful Visitor can belong to a different Tunnel
- config reload: `relay config reload: outcome=applied identities-added=<n> identities-removed=<n> hostnames-added=<n> hostnames-removed=<n> connections-closed=<n> streams-reset=<n> certificate=<unchanged|replaced>` (plus both leaf fingerprints when replaced), `outcome=unchanged`, and `outcome=ignored` at INFO; `outcome=rejected: <reason>` at WARN
- task failures: ERROR `relay task panicked: task=<visitor-intake|tunnel-handshake>`, with that task's `relay-generation` and `connection-id` but never the panic message; the Relay keeps serving (see [security](security.md#panic-reports))

Each Relay runtime logs `relay runtime started` once, before any listener or readiness event. Its `relay-generation` is a UUIDv7 that also appears in Tunnel control-stream snapshots. Visitor routing outcomes and Tunnel connection events carry `relay-generation=<uuid>` and `connection-id=<n>`, from one increasing per-process sequence. Successful routes and routing rejections log at DEBUG; unavailable routes at WARN.

If `readiness-listeners` is set in `relay.toml`, probe those TCP listeners for ingress readiness instead of the Visitor TLS port.

## Reload the Relay config

On Unix, `SIGHUP` makes a Static Relay re-read `relay.toml` and apply `[[tunnel]]` changes without a restart: added Tunnels and identities start working. Removing a caller grant ends that caller's links to the affected hosts. The Relay closes a key's connections when the key loses its last role. Unrelated work continues. Without `[acme]`, it also re-reads `cert-file` and `key-file`, so a renewed certificate serves new Tunnel handshakes. Changes to any other key, or an invalid file, are rejected with a WARN line and the running config keeps serving. A Managed Relay ignores `SIGHUP`. The Endpoint has its own [reload](#reload-the-endpoint-config). See [Config reload](configuration.md#config-reload) for what can change.

```bash
kill -HUP <relay-pid>                     # any Unix host
sudo systemctl reload runewarp-relay      # systemd unit
docker kill -s HUP <relay-container>      # Docker
```

Each of these only confirms that the signal was delivered. Check the outcome in the `relay config reload: outcome=...` log line or the `runewarp_relay_config_reloads_total` metric.

A Relay in Docker reads a config file only when it is mounted. Mount the config directory, not the file: editors and `mv` replace the file with a new inode, which a single-file bind mount never sees.

### Renew a manual Relay certificate

With `cert-file` and `key-file` from an external CA, renew the files, then reload. The Relay re-reads both, checks that the key matches and the leaf covers `hostname`, and serves the new certificate to new Tunnel handshakes; established Tunnel connections keep theirs. If either check fails, the reload is rejected and the old certificate keeps serving. The applied log line shows `certificate=replaced` with the previous and new leaf fingerprints.

Endpoints pin the Relay CA ([ADR 0002](adr/0002-manual-server-ca-and-exclusive-client-trust.md)). Renew from the same CA, or add the new CA to every Endpoint's `ca-file` first: otherwise each Endpoint fails its next reconnect.

With certbot, point `cert-file` at `/etc/letsencrypt/live/relay.example.com/fullchain.pem` and `key-file` at `privkey.pem` beside it, and reload from a deploy hook, which certbot runs only after a successful renewal:

```bash
certbot renew --deploy-hook 'systemctl reload runewarp-relay'
# or, without systemd:
certbot renew --deploy-hook 'pkill -HUP -f "runewarp relay"'
```

The Relay process must be able to read both files. A key handed over with `LoadCredential=` is copied when the unit starts, and `systemctl reload` does not refresh that copy unless your systemd supports refreshing credentials on reload; otherwise restart the unit after a renewal ([service manager](service-manager.md#keys-and-credentials)).

## Reload the Endpoint config

On Unix, `SIGHUP` makes the Endpoint re-read `config.toml` and apply `[[service]]` and `[peers]` changes without a restart, in Static and Managed mode alike: added Services start receiving Visitors or peers, and a changed `backend` applies to new Visitor streams and peer flows. TLS settings, certificates and `visitor-tcp-proxy-protocol` apply only to Visitor traffic. Dropping a caller from `allow-peers` or removing a Service ends its flows at once. Changing the key behind a `[peers]` name applies too, and closes old links first. Any change to `[[forward]]`, including a target, needs a restart and rejects the whole reload. Every reload reads each Service's `cert-file` and `key-file` again, so renewed certificates at the same paths serve new streams. With `[acme]`, a reload also starts issuance for a Terminate-mode Service hostname without its own files that it adds, and stops the renewal of one it removes; other hostnames keep their certificates. Streams already open finish on the backend and certificate they started with. A removed hostname refuses new streams, or goes to the Catch-all Service if one is configured; its open streams finish. A Static Endpoint also applies `relays`: it dials an added Relay address, leaves a kept one's Tunnel connections alone, and withdraws a removed one's connections gracefully within `graceful-shutdown-duration` so existing Visitors and admitted flows can finish, then closes them. Other Tunnel connections stay up throughout. Changes to any other key, a certificate that fails to load or doesn't cover its Service's hostnames, or an invalid file are rejected with a WARN line, and the running Services keep serving. See [Config reload](configuration.md#config-reload) for what can change.

```bash
kill -HUP <endpoint-pid>                  # any Unix host
sudo systemctl reload runewarp-endpoint   # systemd unit
docker kill -s HUP <endpoint-container>   # Docker
```

Each of these only confirms that the signal was delivered. Check the outcome in the `endpoint config reload: outcome=...` log line or the `runewarp_endpoint_config_reloads_total` metric.

To publish a new app, authorize its hostname on the Relay as well ([reload the Relay](#reload-the-relay-config) or update Control), then add its Service and reload the Endpoint. With Endpoint ACME, the new hostname serves HTTPS after `endpoint acme certificate issued: public-hostname=<hostname>`.

An Endpoint in Docker reads a config file only when it is mounted, and Services from `RUNEWARP_SERVICES` are fixed at container start. Mount the config directory, not the file: editors and `mv` replace the file with a new inode, which a single-file bind mount never sees.

## Shutdown

`SIGTERM` or the first `Ctrl-C` starts graceful shutdown; `SIGQUIT` on Unix or a second `Ctrl-C` closes immediately.

- The Relay drops readiness and stops placing new Visitors and links. Existing links can carry flows until they close or the Relay's grace period ends.
- The Endpoint withdraws its connections, refuses new flows and closes empty links. It warns about an unconfirmed withdrawal and exits nonzero if a Relay breaks the withdrawal protocol.
- Both roles give existing Visitors and flows up to `graceful-shutdown-duration` (default `60s`) to finish. A UDP conversation stays open until 60 seconds after its last message, so a recently active Endpoint can take that long to stop.

## Troubleshooting

| Symptom | Likely cause | What to check |
| --- | --- | --- |
| `run` exits with `cert-file file not found` or `key-file file not found` for a Terminate-mode Service | The Service certificate files are missing; this error names the path and gives no command hint | Create or copy the certificate and key to the named paths, or remove the Service's `cert-file` and `key-file` and add `[acme]` |
| `run` exits with `identity-key file not found` and `Hint: runewarp identity init` | No key at the explicitly configured path (only a default path is created on first start) | Fix the path, or run `runewarp identity init` (add `-c <path>` for a non-default config, or `--identity-key <path>` for a Managed config) |
| `identity init` fails with "not supported in managed mode without --identity-key or RUNEWARP_IDENTITY_KEY" | `config.toml` sets `control`, or `RUNEWARP_CONTROL` is set | Pass `--identity-key ~/.local/share/runewarp/identity.key` (or your `identity-key` path) |
| A setting in `config.toml` or `relay.toml` seems ignored | A flag or `RUNEWARP_*` variable overrides it | Check the startup line `config: from environment: ...; overriding config file keys: ...` and unset the variable |
| Startup warns `ignoring unknown environment variable` | A misspelt `RUNEWARP_*` variable, or one for the other role | Use the suggested name; Relay variables start with `RUNEWARP_RELAY_` |
| Relay logs `unauthorized` with `endpoint-identity=rw1...` | That fingerprint is not in the Tunnel's `allow-hosts`, or not enrolled with Control | Compare with `runewarp identity show` on the Endpoint host; update the Relay or ask the Control operator |
| No traffic reaches the backend | No active Tunnel connection | Confirm `runewarp run` is running and can reach the Relay's `tunnel-listeners` over UDP |
| Endpoint cannot connect to a Relay or Control | Trust mismatch | With `ca-file` set, confirm the bundle holds the CA of every Relay and of Control; without it, confirm their certificates chain to system roots |
| Relay drops a Public hostname | No `[[tunnel]]` authorizes it | Check `visitor-hostnames` in `relay.toml`, or in Managed mode confirm Control assigned that hostname |
| Visitor sees a TLS `unrecognized_name` alert for an authorized hostname | The canonical Visitor source IP is outside the Tunnel's `visitor-networks`, or no `[[service]]` matches on the Endpoint | Check the Tunnel's `visitor-networks` (and `visitor-tcp-proxy-protocol` if behind a load balancer, since the Relay checks the canonical source), or check `visitor-hostnames` on each `[[service]]` / add a Catch-all Service |
| Passthrough backend handshake fails | Backend does not speak TLS | Use a TLS backend, or set `visitor-tls = "terminate"` on that Service, which needs named `visitor-hostnames` and a certificate from `cert-file`/`key-file` or `[acme]` |
| Terminate-mode backend fails immediately | Backend expects TLS after the Endpoint terminated it | Remove `visitor-tls = "terminate"` and any `cert-file`/`key-file` from that Service, or point it at a plaintext backend |
| An app behind a Terminate-mode Service redirects to `http://` or a wrong host | Terminate mode adds no HTTP forwarding headers | Set the app's public URL to its `https://` Public hostname |
| `relay` fails with ``unknown field `visitor-proxy-protocol` `` or `RUNEWARP_RELAY_VISITOR_PROXY_PROTOCOL is no longer read` | A config written for v0.3 | Rename to `visitor-tcp-proxy-protocol` and `visitor-tcp-proxy-trusted-networks`, and Service `proxy-protocol` to `visitor-tcp-proxy-protocol`. See the [upgrade guide](upgrading-v0.3-to-v0.4.md) |
| A Relay or Endpoint logs `the other side must be upgraded because it does not speak runewarp-tunnel.1`, or an older Endpoint logs `relay rejected the tunnel session with status 400` | One side runs an older version | Upgrade Relays, Endpoints and Control together; see the [upgrade guide](upgrading-v0.3-to-v0.4.md) |
| `runewarp connect` exits with `is not in [peers]` | The peer name resolves nowhere | Add it to `[peers]` or `--peer`, or ask the Control operator to put it in your directory |
| `runewarp connect` exits with `the peer refused the Service` | The Service doesn't exist on that peer, has no such transport, or its `allow-peers` doesn't admit you | Check `name` and `allow-peers` on the host's Service |
| A peer link fails with `unavailable` | The Relay has no grant for you on the host's Tunnel, or the host is not joined to that Relay | Check the Tunnel's `allow-peers`, and that the host is connected to the same Relay |
| A peer link fails with `too_small` | A path on the way can't carry full-size link packets | See [Path size](#reach-a-peer); Visitor TCP still works on such a path |
| `run` fails with ``unknown field `tls-mode` ``, ``unknown field `hostnames` `` or `needs a scheme` | A config written for v0.3 | Rename `hostnames` to `visitor-hostnames` (write `["*"]` for a Service that had none), write `backend = "tcp://HOST:PORT"`, and replace `tls-mode = X` with `visitor-tls = X`. See the [upgrade guide](upgrading-v0.3-to-v0.4.md) |
| Startup warns about key or state permissions | Group or others can read a private key or ACME state | `chmod 600` the key file or `chmod 700` the state directory; see [Private file permissions](configuration.md#private-file-permissions) |
| `relay` exits with `cert-file file not found` and `Hint: runewarp relay cert` | No `[acme]` and no Relay certificate at the configured or default path | Run the hinted command, set `cert-file` and `key-file`, or add `[acme]` |
| Relay with `[acme]` stays unready | No validated certificate yet | Confirm the Relay hostname resolves to the host and TCP 443 is reachable from the internet |
| Managed Relay stays unready | No successful Relay input apply yet | Confirm Control reaches the Relay and publishes a valid snapshot; see [`managed.md`](managed.md) |
| Managed Endpoint never dials | No successful assignment yet, or an empty one | Confirm the Managed session connects, your fingerprint is enrolled, and Control assigns at least one Relay |
| Assigned Endpoint ACME hostname fails TLS or logs `endpoint certificate expired` / `endpoint certificate error` | Validation blocked on TCP 443, expired certificate awaiting renewal, hosting session disconnected, or CA/cache validation failure | Check `endpoint certificate error`, `endpoint acme recoverable failure`, and `endpoint acme paused`; confirm DNS and public TCP 443 reach the assigned Relay, the hosting session is converged, the Service keeps `managed-hostnames = true` and `visitor-tls = "terminate"`, and `acme.state-dir` is writable (`0700`). Valid cached or previously installed certificates keep serving during Control loss or failed renewals; expired names stay unready until replaced (see [`managed.md`](managed.md#endpoint-input)) |
