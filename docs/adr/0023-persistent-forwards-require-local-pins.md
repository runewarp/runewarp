# Persistent Forwards require local pins

[ADR 0021](0021-endpoint-links-route-by-exact-identity.md) kept a running `runewarp run` process from silently switching a Forward from a removed local `[peers]` pin to a Control-supplied directory entry during that process lifetime, but allowed a fresh start or restart without the pin to resolve the Forward from Control's `peers` directory. That left long-lived local TCP and UDP listeners vulnerable to silent redirection by Control after a restart or when an operator forgot to pin a name locally.

Persistent TCP and UDP Forwards (`[[forward]]` and `--forward`) now resolve literal `rw1` identity fingerprints and local `[peers]` entries only. They never consult Control's Managed `peers` directory at startup, on Managed directory updates, on `SIGHUP` reload, or across process restarts. An unpinned persistent Forward alias logs a warning and carries nothing in Managed mode just as in Static mode. Removing a local `[peers]` pin via `SIGHUP` stops the affected Forwards immediately, retires the old key's links and pending setups even if Control's directory carries the same key, and refuses traffic across later directory updates and process restarts until the operator performs an explicit local rebind in `[peers]` or changes `target` to a literal `rw1` key.

Operators pin persistent Forward destinations by comparing the host's `rw1` fingerprint out of band (for example from `runewarp identity show` on the hosting Endpoint) and recording it in local `[peers]` or directly in `forward[].target`.

Control trust remains deliberate and explicit in two places:

- **One-shot `runewarp connect`.** Unpinned aliases in `runewarp connect PEER/SERVICE` still resolve through Control's `peers` directory, with local `[peers]` pins strictly ahead of Control. Calling an unpinned alias in Managed mode explicitly trusts Control for the key behind that name on that invocation.
- **Wildcard inbound `allow-peers = ["*"]`.** Restricted Service `allow-peers` lists accept literal `rw1` keys and local `[peers]` pins only, never Control directory names. Setting `allow-peers = ["*"]` explicitly delegates inbound caller admission for that Service to the Relay's Tunnel `allow-peers` (and therefore to Control in Managed mode), admitting present and future Relay-authorized callers without reloading the host. Omitting `allow-peers` disables peer ingress, and `allow-peers = []` denies every caller.

## Considered options

- **Keep ADR 0021's process-lifetime guard and allow Control's directory on startup or restart.** Rejected: a process restart or host reboot after removing or omitting a local pin would silently route long-lived local listeners to whatever key Control advertises.
- **Persist a trust-on-first-use (TOFU) pin store on disk.** Rejected: automatic state on disk hides which key a Forward trusts, complicates container and declarative deployments, and still trusts Control on first contact. Explicit `[peers]` entries and literal `rw1` keys keep the trusted key visible in config with no extra state files.
- **Remove Control's `peers` directory from `runewarp connect` too.** Rejected: interactive one-shot calls benefit from Control-supplied names when the operator accepts trusting Control for that call, while still allowing local `[peers]` overrides when independent assurance matters.

## Consequences

- Persistent TCP and UDP Forwards in Managed mode require either a literal `rw1` key in `target` or a local `[peers]` entry; an unpinned alias warns at startup and refuses traffic until pinned locally.
- Control's `peers` directory cannot redirect a persistent Forward at any point in its lifecycle, including across restarts.
- Operators who want independent identity assurance compare `rw1` fingerprints out of band and pin them in `[peers]`; operators who want dynamic Managed discovery use one-shot `runewarp connect` without a local pin or explicit `allow-peers = ["*"]` on Services that should follow Relay caller grants.
