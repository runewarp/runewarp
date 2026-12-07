# Relay certificates

Runewarp Core runs no certificate authority ([ADR 0011](adr/0011-core-issues-no-ca-signed-certificates.md)). Every certificate it presents comes from ACME, from `runewarp relay cert`, or from files the operator supplies. This guide covers where the **Relay certificate** comes from, how Endpoints trust it, how Terminate-mode **Service certificates** fit in, and how Relay ACME ownership works across overlapping Relay instances.

## Relay certificate sources

A Relay instance presents the Relay certificate for its **Relay hostname** on the Tunnel listener. Pick exactly one source in `relay.toml`.

| Source | Configure | Endpoints trust it with |
| --- | --- | --- |
| Relay ACME (TLS-ALPN-01, Let's Encrypt by default) | `[acme]`, or `runewarp relay --acme` | System roots, so no `ca-file`, for a publicly trusted CA; that CA's root as `ca-file` otherwise |
| `runewarp relay cert` | Nothing, or root `cert-file` and `key-file` pointing at its output | The generated `relay.crt` as `ca-file` |
| Operator files from any CA | Root `cert-file` and `key-file` | That CA's certificate as `ca-file`, unless it is already in system roots |

`[acme]` and `cert-file`/`key-file` are mutually exclusive. Without `[acme]`, the Relay reads `cert-file` and `key-file`, defaulting to `$XDG_DATA_HOME/runewarp/relay.crt` and `relay.key`.

Every `[acme]` key is optional, so an empty `[acme]` table works. `email` is optional; without it the account has no contact. `directory` selects any RFC 8555 CA that needs no External Account Binding, and `directory-ca-file` replaces system roots for that directory's TLS and is added to them for checking the issued certificate. Changing `email` or `directory` registers a new account; the current certificate keeps serving until it is due for renewal if it still validates against the new trust roots. The CA must issue certificates valid for more than 24 hours. Enabling `[acme]` accepts the CA's terms, and a publicly trusted CA publishes the Relay hostname to Certificate Transparency logs. See [ACME](configuration.md#acme-acme) for every key.

### Self-signed with `runewarp relay cert`

```bash
runewarp relay cert --hostname relay.example.com
```

This writes an ECDSA P-256 key (unencrypted PKCS#8 PEM, mode `0600`) and a self-signed certificate (PEM, mode `0644`) to the default paths, or to `--cert-file` and `--key-file` (or `RUNEWARP_RELAY_CERT_FILE` and `RUNEWARP_RELAY_KEY_FILE`, or `cert-file` and `key-file` in `relay.toml`). The certificate's only SAN is the normalized Relay hostname. It has no CA `basicConstraints` and its `notAfter` is `99991231235959Z`, the RFC 5280 value for "no well-defined expiration date". `--hostname` may be omitted when `hostname` is set in `relay.toml` or `RUNEWARP_RELAY_HOSTNAME` is set.

The command refuses to overwrite either file. To rotate, delete both files, rerun it, and hand the new `relay.crt` to every Endpoint.

### Operator files

Set root `cert-file` and `key-file` in `relay.toml`. At startup the Relay checks two things: the key matches the leaf, and the leaf's SAN covers the Relay hostname. It verifies no chain or issuer and reads no CA file, so a private CA, a public CA and a v0.2 CA-signed certificate all work. Runewarp never renews or rewrites these files; renewal is the operator's job.

### Trust on the Endpoint

The Endpoint's root `ca-file` (or `--ca-file`) selects **Exclusive CA trust** for every Relay and for Control. Every certificate in that bundle becomes a trust anchor, so a self-signed `relay.crt` works directly. A certificate with CA `basicConstraints` presented as the Relay's end-entity certificate fails with `CaUsedAsEndEntity`, and a hostname outside its SANs fails too. `tests/self_signed_relay_trust.rs` pins this behavior. Omit `ca-file` to use system roots, which is what Relay ACME needs. See [Trust (`ca-file`)](configuration.md#trust-ca-file).

The Relay certificate is unrelated to the Managed **Relay identity**. Endpoints check the certificate; Control checks the identity key (`identity-key`). Neither is derived from the other. There is no `relay identity` command; create the Relay identity key with `runewarp identity init --identity-key ~/.local/share/runewarp/relay-identity.key`, as shown in [Run a Managed Relay](usage.md#run-a-managed-relay).

## Service certificates

A Service in Terminate mode presents a **Service certificate** to Visitors. The Relay certificate is never used for this. In `config.toml`, each Terminate-mode Service takes one of two sources, and the two can mix:

- Per-Service files, with `cert-file` and `key-file` on that `[[service]]`. A Service with its own files uses them even when `[acme]` is set. The leaf's SANs must cover that block's `hostnames` and the key must match. A [wildcard](configuration.md#wildcard-public-hostnames) entry such as `*.preview.example.com` needs the identical wildcard SAN, and is the only way to terminate a wildcard Service, because Endpoint ACME is exact-only.
- Endpoint ACME, with root `[acme]` (or `runewarp run --acme`) for every Terminate-mode (`tcp://`) Service without its own files. Every key is optional: without `email` the account has no contact, and changing `email` or `directory` registers a new account. Each such Public hostname must be authorized on the Relay, resolve to it, and be reachable on TCP 443 for TLS-ALPN-01. Until a hostname has a certificate, its handshake fails closed. Enabling `[acme]` accepts the CA's terms, and a publicly trusted CA publishes each hostname to Certificate Transparency logs.

A Terminate-mode Service with neither fails validation. `[acme]` that no Service uses logs a startup warning.

Core issues no Service certificates. For private ones, use a local CA tool such as `mkcert` or `step`; [the upgrade guide](upgrading-v0.2-to-v0.3.md#3-issuing-new-private-service-certificates) has a recipe. Hand that CA certificate to the Visitors that need to trust it.

## Relay ACME ownership

Relay ACME separates ordinary certificate serving from ACME driving. A replacement Relay instance can serve an immutable, validated **Relay certificate snapshot** (certificate and key only) while the previous process retains exclusive renewal ownership. Neither the snapshot nor the certificate controller carries Public hostname authorization, Endpoint identities or ACME account material. Manual Relay certificates, Endpoint ACME and customer TLS passthrough retain their own paths.

By default the Relay and the Endpoint share `$XDG_STATE_HOME/runewarp/acme/`. The Relay keeps its state in `owner.lock` and `committed/` (holding the `current.json` manifest, a transient `candidate.json`, and `generations/`), and the Endpoint keeps rustls-acme `cached_account_*` and `cached_cert_*` files beside them. Neither role reads the other's certificate, because certificates are keyed by hostname and the Relay hostname is never a Public hostname. Each role keeps its own ACME account, even with the same `acme.email`. Both roles create a defaulted directory with mode `0700`; if you create a shared `state-dir` by hand, make it `0700` too, or both roles log a warning.

### Ownership and persistence

Every cooperating owner on one host must share the same private local `acme.state-dir` (from `relay.toml`), including the same stable `owner.lock` inode. Core uses a nonblocking OS file lock. Ownership lasts until actual process exit, including after Managed drain, runtime cancellation or dropping a controller. Core deliberately retains its private descriptor for the process lifetime. There is no voluntary unlock, PID/age check, expiry, lease or file replacement that allows takeover. Do not unlink the lock, replace its directory, duplicate/pass its descriptor or fork an owner. Normal spawned executables do not inherit the descriptor. This is local cooperative ownership, not distributed locking or protection against nonparticipating software.

The state directory and its children must be private to the operator. Core creates directories with mode `0700` and material files with mode `0600`, and requires Unix permission and directory-sync support. The configured `acme.state-dir` may be a symlink to a directory. Inside it, the Relay refuses a symlink, or anything that isn't a real directory or regular file, at `owner.lock`, `committed/`, `committed/generations/` and each file it reads or writes under `committed/`. A group- or other-writable state directory logs a warning, but its users can still plant or replace ACME state, including the account key, so keep it `0700` if that is a risk. A loose mode on existing material logs one warning per path when the Relay acquires ownership, and Core leaves the mode alone. See [Private file permissions](security.md#private-file-permissions). Use a filesystem whose local process-lock, atomic rename, file `sync_all` and directory `sync_all` semantics are supported. Network filesystems, physical power-loss behavior and storage-driver guarantees require their own validation.

`committed/generations/` retains at most two referenced complete cache generations. Each generation has an immutable owner cache blob and a separate `.pem` serving export containing only certificate/key material. Passive readers open only the manifest and serving export. Owner cache blobs bind the hostname, contact and CA directory and contain the account key and certificate state. A readable malformed account key blocks driving; Core does not silently replace it with a new account.

Publication writes and syncs both complete files, atomically renames them, syncs the generation directory, then writes and syncs the manifest candidate, atomically replaces `current.json`, and syncs its directory. The prior complete generation remains referenced. Candidate names are bounded; cleanup is synced before another publication. A crash before acknowledgment can recover either the old or new complete committed generation. Reopen rechecks material, repairs a missing/corrupt current generation from the prior complete generation where available, re-establishes durability and removes uncommitted candidates. A failed publication blocks export until reopen and recovery succeed. Never copy a live mutable `DirCache` file to warm another process.

### Process integration

The ordinary CLI Relay path uses the controller too. It automatically attempts ownership, independently validates committed material against native system trust roots plus any `acme.directory-ca-file` certificates, and makes a real TLS connection through `<hostname>:443` to observe the consumed challenge route before polling ACME. This path uses `acme.directory` (Let's Encrypt production by default) over HTTPS trusted by `acme.directory-ca-file` alone when set, or by system roots, the optional `acme.email` contact, a minimum remaining lifetime of 24 hours, a one-hour certificate safety margin, a five-minute recovery timeout and one-second retry intervals. A first boot stays unready until exclusive issuance and durable validation succeed. Visitor listener bind-port warnings remain advisory because ingress can map external TCP 443 to a different local port.

An embedding rollout caller uses `RelayRuntime::prepare_listeners_with_acme` and its `certificate_controller()` handle. `PreparedRelay::bind_listeners_with_acme` exposes the same lower-level construction. Both take a `RelayRuntimeGeneration` the caller mints fresh for every start; pass the same value to `TraceRole::Relay` so exported spans match the generation the runtime reports. `RelayAcmeOptions::from_config` builds these CLI defaults from a `RelayConfig` for a caller to adjust. `RelayAcmeOptions::new` selects explicit ownership requests, accepts the certificate trust/lifetime policy, HTTPS CA transport and `ChallengeRouteObserver`, and leaves ACME idle until `request_ownership()`. The normal QUIC and exact-Relay-hostname TCP challenge resolvers are installed at initial bind. Activation never rebuilds a listener or restarts the replacement process.

`install_snapshot` revalidates an authenticated owner export for the receiver's exact hostname, signing-key correspondence, trusted chain, current validity and minimum remaining lifetime. Invalid replacement material leaves the last-good snapshot untouched. `RelayCertificateSnapshot::to_pem` is private transport material and must never be logged. An owner can call `export_snapshot(required_remaining)` before drain to revalidate and confirm durable storage. This synchronous I/O operation belongs on a caller-owned blocking worker with a bounded pre-drain wait. It does not wait for a CA order to finish or promise that every renewal will complete.

The caller must include its entire warm, drain, takeover, finite recovery and clock allowance in `required_remaining`, and choose a compatible `CertificateValidation`, recovery timeout and safety margin. It must check replacement readiness and recovery prerequisites before irreversible drain. An export or readiness failure means aborting that planned drain while the old Relay is usable. Core does not supply rollout phases, coverage policy, process supervision or ingress configuration.

After the old process exits, `request_ownership()` begins bounded takeover. The lock independently prevents ACME work before exit even if this request arrives early. Under ownership, Core loads and recovers its cache, installs an ephemeral owner-only TLS route proof and invokes the observer. The proof is never an ordinary serving certificate or valid ACME authorization. The observer must return the fingerprint it actually observed through the exact Relay-hostname TCP `acme-tls/1` path and a bounded consumed route version. A desired configuration, promotion event, handling log or unverified marker is insufficient. The built-in `TcpChallengeRoute` checks the actual peer certificate and ALPN through the selected ingress. Its observation covers that network vantage; routed deployments needing an external routing authority must supply their external witness through the same production interface. The caller must keep that route stable and call `challenge_route_lost()` before revoking its evidence or changing it away from this owner.

Only then does Core create and poll ordinary rustls-acme state. Challenge TLS uses its active resolver only while this process owns the lock. Ordinary Tunnel TLS continues using the independently validated snapshot through slow/failed loading and acquisition. An active deployment event alone never replaces it. A cached candidate or newly stored certificate must independently pass validation and the durability barrier before ordinary serving changes. Snapshot material never answers an ACME challenge. Tunnel ALPN `h3`, pinned-identity mTLS and Public hostname passthrough remain separate.

`status()` reports certificate availability, ownership, driving, maintenance, fingerprint, expiry, consumed route version and sanitized failure reason. These facts are not rollout eligibility, application health or process-exit proof. Relay readiness also requires a usable certificate when Relay ACME is configured, alongside the existing Managed authorization gate. No snapshot means no ordinary Tunnel certificate and no readiness; the challenge path remains available for the sole owner's first issuance.

### Drain and failure recovery

Drain may interrupt acquisition or renewal. Dropping the polled rustls-acme state cancels its local futures; cache I/O workers remain covered by the process-held lock until they finish or the process exits. There is no remote cancellation, transferred order, in-flight observer or graceful quiesce guarantee. Abandoned and repeated CA orders are accepted. A drained process retains ownership until exit, and a drained Relay never reopens admission.

The replacement keeps its validated snapshot while ownership, storage, routing or issuance recovers. Recovery has a finite monotonic timeout. Independent wall-clock checks also prevent new Tunnel handshakes and Visitor placement when the snapshot reaches its safety margin or is no longer time-valid. The runtime watchdog enters terminal maintenance and fast-stops ingress on either deadline; it does not resume the drained old process. Successful durable active validation ends initial activation or route-only recovery. After a renewal failure, reloading the same certificate preserves the original recovery deadline; a durable renewed certificate ends that recovery attempt. Core performs controller filesystem work on blocking workers so slow storage does not prevent its watchdog or live TLS handling from progressing.

Each failed activation attempt logs a WARN `relay acme failed: relay-hostname=<host>: <stage>: <cause>` line, the same shape as `endpoint acme failed`. The stage, where the failing step has one, tells a bad `state-dir` (`certificate ownership unavailable`, `certificate storage unavailable`) apart from an unconsumed challenge route and from ACME work (`ACME acquisition or persistence failed`, `ACME renewal or persistence failed`), and the cause carries the error's source chain, such as `certificate directory is not a directory` (a symlinked or non-directory state entry; the message does not separate the two), `Permission denied`, the CA's problem response or `Connection refused`. Retries run every retry interval, so the Relay logs a cause once and again only when it changes or after a stored certificate ends recovery. `status().failure` stays the sanitized stage name without the cause. The Endpoint logs `endpoint acme failed: public-hostname=<host>: <cause>` with the same cause chain but no stage, once per error event on rustls-acme's own retry backoff.

Without a usable snapshot, including owner death before the first export, no traffic eligibility is inferred. The next process must acquire the lock, observe its consumed challenge route and successfully issue, validate and persist a certificate. Finite recovery can end in an explicit interruption and maintenance. Neither retained certificates nor these local tests establish seamless QUIC migration or general zero downtime.

### Regression seams

- `CertificateOwner` is tested in real processes because only an OS lock and process death establish exclusion across runtimes.
- The public rustls-acme cache traits and filesystem adapter are tested with invalid material, read/write/rename/sync failures and process exit before and after publication boundaries because recovery must expose complete committed generations.
- `RelayRuntime` and `PreparedRelay` are tested with real authenticated Tunnel handshakes, a consumed TCP ingress, a local TLS fake CA and a controlled certificate clock because utility-only tests cannot establish listener continuity, challenge ownership or admission shutdown. The fake CA validates CSR signatures and observes the real TLS challenge; it deliberately does not implement public-CA policy or JWS authentication. No public CA is needed.
