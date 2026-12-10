# Release automation

This is the canonical automation contract for CI, publication gates, trust and cache boundaries, secrets, and artifact lineage. For human release actions and recovery decisions, use [`release-guide.md`](release-guide.md); this document does not repeat that runbook.

## CI coverage

The repository now uses eight top-level workflows and one shared workflow:

- `CI` validates source changes on pull requests and `main` pushes without publishing trusted artifacts.
- `Nix` builds and smoke-tests the first-party Nix flake on `x86_64-linux`, `aarch64-linux`, and `aarch64-darwin` on every push to `main` and on pull requests that touch the flake or Rust build inputs (see [Nix workflow](#nix-workflow)).
- `Images` runs only after a successful `CI` workflow completion for a push to `main`, publishes the trusted `main` image lineage by digest, smoke tests that published lineage on both release architectures, cosign-signs and verifies the merged index by digest, and records the merged index digest on its aggregate `Images` job.
- `Release` validates, verifies, signs, attests, and stages one release candidate for a signed stable `vX.Y.Z` tag without publishing public Docker tags, crates, Homebrew updates, or AUR packages, and verifies the public Nix tag on all three supported systems.
- `Publish` runs when the draft GitHub Release is published (or via manual `workflow_dispatch` from `main` for post-publish recovery), verifies the published release and its attestations, promotes the signed candidate digest to Docker version and floating tags, publishes the crate to crates.io (unless paused), updates and verifies the Homebrew tap formula, publishes the `runewarp-bin` and `runewarp` AUR packages, and verifies the published archives, packages, and Docker tags (see [Publish workflow](#publish-workflow)).
- `Prune Docker tags` runs weekly on a schedule (and via `workflow_dispatch`) to report or prune Docker Hub commit tags older than 90 days (see [Docker tag retention](#docker-tag-retention)).
- `Archive check` runs the shared `Release archives` workflow read-only on pull requests that change release automation, packaging config, or build inputs, and weekly for `main` (see [Archive check](#archive-check)).
- `AUR runewarp-git` (`.github/workflows/aur-git.yml`) validates the static `packaging/aur/runewarp-git` recipe in `archlinux:base-devel` on pull requests, `main` pushes, a weekly schedule, and manual dispatch, and pushes recipe updates to the AUR only from `main` after go-live creates the package (see [AUR packages](#aur-packages)).
- `Release archives` (`.github/workflows/archives.yml`) is the shared `workflow_call` workflow that builds, smoke tests, packages, verifies, lints and install-tests the archives and `.deb`/`.rpm` packages for one source commit, including a live systemd run of the packaged units and a live Tunnel with each static musl binary. Only `Release` and `Archive check` call it.

The `CI` workflow is the required aggregate check for normal changes. It currently validates:

- release metadata structure through `./scripts/validate-release-metadata ci`
- release metadata resolution, Docker Hub lookup, release gates, distribution checks, and workflow contracts through `./scripts/test-automation`
- Linux Cargo install from source through `./scripts/check-distribution cargo-install`
- macOS Cargo install from source through the same distribution-check script
- crate packaging readiness through `./scripts/check-distribution package-readiness`, which runs `cargo publish --dry-run` unless [crates.io publishing is paused](#cratesio-publishing-pause)
- Rust formatting, Clippy, dependency advisory scanning through `./scripts/audit-dependencies`, tests, and docs
- Docker image build plus `--version` startup through `./scripts/check-distribution docker-image`
- the end-to-end Docker example smoke test
- workflow syntax through `./scripts/lint-workflows`

These checks run on both pull requests and `main` pushes and roll up into one required `CI` status.

The Rust-contract job bootstraps a pinned `cargo-binstall` release so `./scripts/audit-dependencies` can install the repository-pinned `cargo-audit` binary without compiling the audit tool on each fresh runner. The script retains a locked source-install fallback for local environments without `cargo-binstall`.

Local workflow edits can run `./scripts/lint-workflows` directly, and `./scripts/test-automation` exercises the repository-owned Ruby workflow helpers against the same public entry points used by CI.

CI cache scope stays intentionally split by trust level:

- pull request runs share Rust dependency and Docker Buildx layer caches only with later runs of that same pull request
- trusted `main` pushes use their own Rust dependency caches and one shared trusted-`main` Docker Buildx cache namespace
- release jobs do not read from the CI cache namespace

## Images workflow

The `Images` workflow is the trusted mainline publication stage. It:

1. triggers only from successful `CI` completion on a push to `main`
2. validates release metadata in `images` mode from the trusted commit checkout
3. publishes per-architecture commit tags for that exact commit from native `ubuntu-26.04` and `ubuntu-26.04-arm` runners, with max-mode BuildKit provenance that records the commit as the `RUNEWARP_BUILD_COMMIT` build argument and the `Images` run URL as the builder ID, and passes each pushed digest to later jobs
4. smoke tests each published architecture by that digest, on its native runner, before any manifest merge
5. builds the merged index from those exact digests into the mutable `main` tag plus the bare 12-character commit tag, then fails unless the commit tag lists exactly the manifests of the smoked sources, image and attestation manifests alike
6. installs pinned `sigstore/cosign-installer` and runs `./scripts/release-docker-image sign-main` (with `id-token: write` scoped only to the `merge` job) to cosign-sign the merged index by the digest the merge step recorded (keyless, idempotent per identity) and verify the signature against the `Images` workflow identity; if signing or verification fails after the tags moved, the run fails without rolling tags back
7. once the merge and signing succeed, has its aggregate `Images` job write the merged index digest as a notice annotation titled `Image index digest`

### Main image signature identity

The expected signer for `main` and commit-tag images is a keyless Sigstore certificate issued by `https://token.actions.githubusercontent.com` for `^https://github\.com/runewarp/runewarp/\.github/workflows/images\.yml@refs/heads/main$`. Signing is idempotent per identity, and a later `Release` tag run on the same digest still adds and verifies its own `release.yml@refs/tags/<tag>` signature without conflict.

Consumers such as `runewarp-cloud` must verify the digest before deployment and deploy only digests that verify, so an unsigned image left behind by a failed signing step is never deployed:

```sh
IMAGE_DIGEST="sha256:..."
cosign verify \
  --certificate-identity-regexp '^https://github\.com/runewarp/runewarp/\.github/workflows/images\.yml@refs/heads/main$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  "docker.io/runewarp/runewarp@${IMAGE_DIGEST}"
```

Each run is named `Images for <commit SHA>` after the commit it builds. GitHub attaches a `workflow_run` run, and its checks, to the default-branch tip when it starts rather than to that commit, so the run name is how `Release` finds it. Runs triggered by pull request or failed `CI` completions are skipped and also land on the tip.

The recorded index digest is the release handoff artifact. Only the `Images` job of that run can write its annotations, so the digest is bound to the run that smoke tested it. The later stable release does not rebuild Docker images or trust a tag; it promotes that digest only after checking its content and provenance. Nothing here relies on Docker Hub tag immutability; the release guide covers [turning it on](release-guide.md#docker-hub-tag-immutability) as defence in depth.

For warm trusted-`main` repeats, `Images` reads and refreshes the same trusted-`main` GitHub Actions Buildx cache namespace that the x64 `CI` Docker contract job warms first. Pull request Docker caches stay isolated per pull request and never cross into trusted publish jobs.

## Nix workflow

The first-party Nix flake (`flake.nix` and `flake.lock`) builds Runewarp from source for `aarch64-darwin`, `x86_64-linux`, and `aarch64-linux` and exposes `packages`, `apps`, and `checks` (with no devShell, overlay, or NixOS module):

- `nixpkgs` follows the current stable branch (`nixos-26.11`), with no Rust overlay; `flake.lock` updates are manual and reviewed during release prep.
- `buildRustPackage` builds from the checked-in `Cargo.lock` with one fixed output hash in `cargoLock.outputHashes` (`"h3-0.0.8"`) covering the single `runewarp/h3` fork commit. Refresh that hash in the same change whenever the `runewarp/h3` fork commit is bumped.
- `RUNEWARP_BUILD_COMMIT` comes from `self.rev` on clean Git and GitHub inputs, so `-dev` builds report the exact flake revision (`runewarp X.Y.Z-dev (<12-char rev>)`) and stable versions print `runewarp X.Y.Z`. A dirty local tree falls back to its parent commit (`self.dirtyRev` without the `-dirty` suffix); that fallback is local-only.
- The package derivation sets `doCheck = false` because `CI` already runs `cargo test`. The flake `checks` are the package build (`package`) and a `--version` smoke check (`version`).

The `Nix` workflow (`.github/workflows/nix.yml`) runs on every push to `main` and on pull requests that touch `flake.nix`, `flake.lock`, `Cargo.toml`, `Cargo.lock`, `build.rs`, or `.github/workflows/nix.yml`. It has three native platform jobs (`ubuntu-26.04`, `ubuntu-26.04-arm`, and `macos-26`) and an aggregate `Nix` job. Each platform job installs Nix through a SHA-pinned `DeterminateSystems/nix-installer-action`, runs `nix flake check --no-write-lock-file --print-build-logs`, and runs `nix run . -- --version`, asserting the exact version string derived from `Cargo.toml` and `git rev-parse HEAD`.

## Release workflow

The `Release` workflow stages release candidates and publishes nothing public except the cosign signature on the candidate image digest. Publishing the draft GitHub Release is the single release gate (see [Publish workflow](#publish-workflow)). `Release` has two entry paths:

- pushing a stable `vX.Y.Z` tag for the candidate run
- `workflow_dispatch` with `mode=rehearsal` plus `release_tag` to validate the current `main` candidate without signing, attesting, or staging

### Candidate tag run

For `vX.Y.Z` tag pushes, the workflow pins every checkout to the event commit (`github.sha`) rather than the mutable tag ref and:

1. validates release metadata against the tagged source tree
2. verifies that the tagged commit is already reachable from `origin/main`, so release tags cannot stage branch-only commits
3. verifies the SSH-signed tag against `.github/release-allowed-signers`
4. verifies that the tagged commit already has a successful aggregate `CI` check run from the `.github/workflows/ci.yml` push run on `main`, and a successful aggregate `Nix` check run from the `.github/workflows/nix.yml` push run on `main`
5. runs `./scripts/resolve-images-lineage`, which lists this repository's `.github/workflows/images.yml` `workflow_run` runs on `main` named `Images for <tagged commit>`, ignores skipped runs, requires the latest remaining run to have succeeded and recorded one `Image index digest` annotation on its `Images` job, and outputs the recorded digests newest first plus `candidate_digest` for the run summary. The search covers the newest 1,000 `Images` runs, the most the GitHub API lists for a filtered query
6. renders the changelog-driven release notes preview and writes the run summary including the candidate image digest
7. checks whether crates.io publishing is paused and whether the crates.io version already exists, and runs only `cargo publish --dry-run` (outside the `release` environment, with no registry credentials) unless paused
8. builds, verifies, and install-tests the [native release archives and Linux packages](#native-release-archives) from the gated release commit in parallel with the crate dry-run job
9. runs `homebrew-candidate` on `macos-26`, `ubuntu-26.04`, and `ubuntu-26.04-arm` against the verified archive bundle using `file://` URLs: renders `Formula/runewarp.rb`, installs from a local tap, checks exact `runewarp X.Y.Z` output from `--version`, runs `brew test`, `brew audit --strict` and `brew style`, live-tests the Endpoint service with `brew services` on `macos-26`, and uninstalls (see [Homebrew tap](#homebrew-tap))
10. runs `aur-candidate` on `ubuntu-26.04` inside a digest-pinned `archlinux:base-devel` container as a non-root `builder` user: renders `runewarp-bin` (using `file://` tarballs from the verified archive bundle) and `runewarp` (from the run commit), generates `.SRCINFO` with `makepkg --printsrcinfo`, checks both PKGBUILDs and built packages with `namcap`, verifies the `aarch64` tarball checksum and `.SRCINFO` entries, builds both packages on `x86_64`, installs `runewarp-bin`, checks exact `runewarp X.Y.Z` `--version` output, doc/license paths and the installed systemd units against a checkout of the release commit, removes `runewarp-bin` alone and requires its units gone, reinstalls it, swaps to `runewarp` via conflict replacement, re-checks `--version` and the units, and uninstalls, requiring the units to be gone (see [AUR packages](#aur-packages))
11. after the crate dry-run and archive pipeline pass, runs `docker-candidate` (`./scripts/release-docker-image candidate`) in the `release` environment: picks the newest recorded digest, verifies both `linux/amd64` and `linux/arm64` manifests, verifies both architectures' provenance (see [Image provenance](#image-provenance)), probes the amd64 image by digest for exactly `runewarp X.Y.Z`, checks with `docker buildx imagetools create --dry-run` that promotion would publish that exact digest, cosign-signs the candidate digest keylessly if the release identity does not yet verify, verifies the signature for the [release identity](#release-signature-identity), creates no Docker tags, and outputs `digest`, `image_ref`, and `signature_verified` plus a candidate-image summary
12. after `docker-candidate` reports `signature_verified=true`, runs `archive-attest`: downloads the verified archive bundle, writes `runewarp-X.Y.Z-image.txt` containing the full `docker.io/runewarp/runewarp@sha256:…` reference, and attests every file of the tag's [release generation](#release-generations) (its `.tar.gz` archives, four `.deb`/`.rpm` packages and `runewarp-X.Y.Z-sha256sums.txt`) plus `runewarp-X.Y.Z-image.txt`
13. once `crate-release`, `archives`, `homebrew-candidate`, `aur-candidate`, `docker-candidate`, and `archive-attest` succeed, stages every attested asset on a draft GitHub Release with notes that include both `docker pull runewarp/runewarp:X.Y.Z` and `docker pull runewarp/runewarp@sha256:…`, and never publishes the draft (see [Draft GitHub Release](#draft-github-release))
14. runs `nix-tag-check` in parallel after the gate passes, executing `nix run github:runewarp/runewarp/vX.Y.Z -- --version` on `x86_64-linux`, `aarch64-linux`, and `aarch64-darwin` and requiring `runewarp X.Y.Z`

A `CI` or `Nix` check run counts for step 4 only when the GitHub Actions app produced it and its details URL leads to this repository's own `push` run of `.github/workflows/ci.yml` or `.github/workflows/nix.yml` for the tagged commit on `main`, in the same check suite. A same-named check from another app, workflow, fork, event or commit is ignored, and every check run that does count must be successful. In step 5, runs from another workflow file, a fork or another commit are likewise ignored. The workflow token has `actions: read` for these run lookups.

### Image provenance

Before signing, `./scripts/release-docker-image candidate` reads the BuildKit provenance of the index (`docker buildx imagetools inspect --format '{{json .Provenance}}'`) and, for both `linux/amd64` and `linux/arm64`, requires:

- the `RUNEWARP_BUILD_COMMIT` build argument to equal the full release commit SHA
- the builder ID to be the URL of the trusted `Images` run from step 5, with or without `/attempts/N`

SLSA v0.2 and v1 provenance predicates are both read. A missing platform, a missing predicate or any mismatch fails the candidate before signing. BuildKit provenance is unsigned registry metadata, so this is a consistency check; the binding between digest, run and commit comes from the run's annotation.

### Release signature identity

The expected signer is a keyless Sigstore certificate issued by `https://token.actions.githubusercontent.com` for `^https://github\.com/runewarp/runewarp/\.github/workflows/release\.yml@refs/tags/<escaped tag>$`. Signing is idempotent per identity: if a `.sig` tag already exists from another identity (such as `images.yml`) and does not verify for the release tag identity, `candidate` signs the digest to add the release identity's signature and fails only if verification still fails after signing.

The GitHub Release title is the bare semantic version string (for example `0.1.0`), not a prefixed product name.

### Rehearsal mode

For manual `rehearsal` (`workflow_dispatch` with `mode=rehearsal`), the workflow runs entirely outside the `release` environment with no secrets and:

1. runs the current workflow definition and scripts from `main`
2. requires a stable `release_tag` input that matches `Cargo.toml`
3. validates release metadata and release-notes rendering
4. skips signed-tag, prior-CI, and prior-Nix checks because rehearsal happens before a candidate tag is pushed
5. resolves the `main` commit's recorded `Images` index digest via `./scripts/resolve-images-lineage` and runs `docker-rehearsal` (`./scripts/release-docker-image rehearse`) to check the `imagetools create --dry-run` planned-index comparison against that recorded index without running provenance/`--version` probes, signing, or creating tags
6. checks whether crates.io publishing is paused and whether the version already exists, and runs `cargo publish --dry-run` unless paused
7. summarizes the workflow ref, release source ref, release commit, candidate image digest, planned Docker tags, and rendered release notes preview
8. builds, smoke tests, packages and verifies fresh native release archives from the candidate commit, uploaded as `rehearsal-archives-vX.Y.Z`, which a real tag run never reuses, and runs `homebrew-candidate` on all three targets and `aur-candidate` in `archlinux:base-devel` against that bundle
9. skips candidate image signing, archive attestation, and GitHub Release staging

Rehearsal still writes into the trusted release Rust cache scope for the selected `release_tag`, so the later candidate tag run can reuse the warmed crate build state.

## Publish workflow

`.github/workflows/publish.yml` (`Publish`) turns draft publication into the single release gate. It triggers on:

- `release: types: [published]` (runs the workflow file at the tag commit with ref `refs/tags/vX.Y.Z`; prereleases, drafts, and non-`vX.Y.Z` tags are skipped)
- `workflow_dispatch` from `main` with inputs `release_tag` (required `vX.Y.Z`), `targets` (validated comma-separated subset of `docker,crates,homebrew,aur,verify`, default `docker,crates,homebrew,aur,verify`), `dry_run` (boolean, default `true`), and `allow_create` (boolean, default `false`; go-live only, passes `--allow-create` to `./scripts/publish-aur-package` in `aur` and `aur-dry-run`)

Because `release: published` runs the workflow at the tag commit, the publish gate is active starting from the first tag whose commit contains `.github/workflows/publish.yml`. Post-publish recovery and legacy releases use `workflow_dispatch` from `main`.

Job graph and contracts:

1. `verify-release` (always runs, no `release` environment, `contents: read`, `attestations: read`): fetches the release by event id (or by tag for dispatch), requires it to be published and non-prerelease, peels and verifies the remote signed tag `refs/tags/vX.Y.Z` to `release_commit`, requires the exact expected asset set of the tag's [release generation](#release-generations) (the generation's archives, packages and manifest plus the image record when `docker` is selected; with or without the image record when `docker` is omitted so legacy releases without one pass), downloads every asset and verifies its build attestation (`release.yml`, `refs/tags/vX.Y.Z`, `release_commit`), verifies every archive and package against `runewarp-X.Y.Z-sha256sums.txt`, verifies GitHub's immutable-release attestation with `gh release verify`, and when `docker` is selected reads `runewarp-X.Y.Z-image.txt` and verifies the cosign signature for the release tag identity.
2. `docker` (and `docker-dry-run` when `dry_run=true`): promotes the verified candidate digest from `runewarp-X.Y.Z-image.txt` via `./scripts/release-docker-image promote` (with `--dry-run` in `docker-dry-run`, which has no `release` environment and no credentials). Real `docker` runs in `environment: release` under concurrency group `publish-docker` (`cancel-in-progress: false`) across all versions. It writes `X.Y.Z` (failing if `X.Y.Z` already exists on a different digest) and recovers each floating alias (`X.Y`, `X`, `latest`) independently, running planned-index dry-run, re-reading each tag after write, checking the cosign signature, and rechecking alias ownership right before each write (`latest` = highest published stable release, `X` = highest in `X.*`, `X.Y` = highest in `X.Y.*`).
3. `crates` (and `crates-dry-run` when `dry_run=true`): checks out `release-source` pinned to `needs.verify-release.outputs.release_commit`. Real `crates` runs in `environment: release` under concurrency group `publish-crates` (`cancel-in-progress: false`) across all versions and publishes behind the existing pause switch and crates.io version-existence check. `crates-dry-run` uses no `release` environment and no `CARGO_REGISTRY_TOKEN` and runs only `cargo publish --dry-run`.
4. `homebrew` (and `homebrew-dry-run` when `dry_run=true`) plus `homebrew-verify`: real `homebrew` runs in `environment: release` under concurrency group `publish-homebrew` (`cancel-in-progress: false`) across all versions, mints a short-lived GitHub App installation token with pinned `actions/create-github-app-token` (`TAP_APP_ID`, `TAP_APP_PRIVATE_KEY`, scoped to `runewarp/homebrew-tap`), verifies API access to the tap, renders `Formula/runewarp.rb` from the published release checksum manifest with release download URLs, commits as `Runewarp Maintainers <maintainers@runewarp.com>` only when the formula changed (refusing any lower version than the tap already holds), and pushes `main` (bootstrapping `main` with `Formula/runewarp.rb` and `README.md` if the tap is empty). `homebrew-dry-run` uses no `release` environment and no credentials, clones the tap read-only, and renders and diffs only. After `homebrew` succeeds, `homebrew-verify` installs `runewarp/tap/runewarp` on `ubuntu-26.04`, `ubuntu-26.04-arm`, and `macos-26`, asserts exact `runewarp X.Y.Z` `--version` output, and uninstalls.
5. `aur` (and `aur-dry-run` when `dry_run=true`): a matrix over `runewarp-bin` and `runewarp` (`max-parallel: 1` on `aur`) running on `ubuntu-26.04` inside the digest-pinned `archlinux:base-devel` container. Real `aur` runs in `environment: release` under concurrency group `publish-aur` (`cancel-in-progress: false`) across all versions: it re-renders with published GitHub Release URLs (`runewarp-bin`) or the verified signed-tag commit (`runewarp`), re-validates in the Arch container against a checkout of the verified release commit (`makepkg --printsrcinfo`, `namcap`, build, install, exact `--version`, installed systemd units for that release's [contract generation](#release-contract-generations), uninstall), preflights package ownership through the AUR RPC info endpoint against `vars.AUR_ACCOUNT` (default `dtcristo`), clones `ssh://aur@aur.archlinux.org/<pkg>.git` with `AUR_SSH_PRIVATE_KEY` and a `known_hosts` pinned to ED25519 `SHA256:RFzBCUItH9LZS0cKB5UE6ceAYhBD5C8GeOBip8Z11+4`, compares every tracked file (bumping `pkgrel` for same-version packaging-only changes, refusing lower versions, and skipping when unchanged), commits as `Runewarp Maintainers <maintainers@runewarp.com>`, and pushes `master`. `aur-dry-run` uses no `release` environment and no credentials, re-renders and re-validates in the Arch container, and runs `./scripts/publish-aur-package --dry-run` against the public HTTPS AUR repo.
6. `verify-published`: runs whenever `verify-release` passed regardless of sibling job results (`always() && !cancelled() && needs.verify-release.result == 'success' && ...`) as one leg per Linux release target (`x86_64` and `aarch64`, glibc and musl) on native `ubuntu-26.04` and `ubuntu-26.04-arm` runners, without waiting on `homebrew` or `aur`. Each runner checks out the verified release commit and runs `./scripts/verify-published-packages --tag <tag> --repository <repo> --target <target> --repo-root <checkout>` to verify every tarball and `.deb`/`.rpm` package of the tag's release generation against `sha256sums.txt`, check every entry under each Linux tarball's `systemd/` against the release commit's units by path, and run its target's probe with `--platform` set to that target's platform: distro install smokes of the `.deb` and `.rpm` for a glibc target, or `--version` and `--help` of the extracted archive binary in clean `alpine:3.23` and `debian:11` images for a musl target. A leg whose target the tag's generation predates (a musl leg for v0.3.0) verifies the manifest and units and skips its probe; the amd64 runner also runs `./scripts/release-docker-image verify-published` (on non-dry-runs with an image record) to confirm `X.Y.Z` and every currently owned floating alias resolve to the recorded digest.

### Homebrew tap

`scripts/lib/runewarp/homebrew.rb` renders `Formula/runewarp.rb` from `packaging/homebrew/runewarp.rb.erb`, the release version, the SHA-256 checksum manifest, and a URL base (`./scripts/render-homebrew-formula`), and publishes tap updates (`./scripts/publish-homebrew-tap`).

- Formula contract: `desc` is normalized from `Cargo.toml` to satisfy Homebrew strict audit rules (80 characters or fewer, no leading formula name or article, no trailing period), `homepage "https://runewarp.com"`, `license "Apache-2.0"`, and `test do` checks `runewarp --version`. For releases from `0.4.0` on (`Homebrew::SERVICE_SINCE`, the first with `runewarp run`), a `service` block runs the Endpoint on macOS only: `run macos: [opt_bin/"runewarp", "run"]` with no flags, so it reads the user's default config and identity paths, `keep_alive true`, `stop_timeout 90` (launchd's `ExitTimeOut`, above the 60s graceful default), and `log_path` and `error_log_path` both `var/"log/runewarp.log"`. It has no `run linux:`, so Linux Homebrew generates no service; Linux users get the systemd units from the native packages. Earlier releases render without the block, so Publish recovery for them never ships a service that runs a missing subcommand. Plain `X.Y.Z` releases let Homebrew infer `version` from the tarball filename so `brew audit --strict` passes without a redundant `version` stanza; non-`X.Y.Z` builds such as `-dev` emit an explicit `version`.
- Platform support: stable installs the prebuilt `runewarp` binary from the `aarch64-apple-darwin`, `aarch64-unknown-linux-gnu`, and `x86_64-unknown-linux-gnu` tarballs (`bin.install "runewarp"`). Intel macOS leaves stable unset so Homebrew rejects non-`--HEAD` installs with its HEAD-only diagnostic directing users to `brew install --HEAD runewarp/tap/runewarp`.
- `--HEAD` builds: `head do` points at `https://github.com/runewarp/runewarp.git` (`branch: "main"`) with `depends_on "rust" => :build` scoped to head and installs via `system "cargo", "install", *std_cargo_args` (which already includes `--locked`).
- Pre-publish and PR checks: `Release` (tag push and rehearsal) and `Archive check` (pull requests touching release automation, packaging, or build inputs) run `homebrew-candidate` on `macos-26`, `ubuntu-26.04`, and `ubuntu-26.04-arm` against local `file://` archives (install, exact `--version`, `brew test`, `brew audit --strict`, `brew style`, uninstall). On `macos-26` it also runs `./scripts/smoke-homebrew-service --formula runewarp/candidate/runewarp` before uninstalling: it refuses to run if a config or identity already exists at the default paths, provisions both the way the [service-manager guide](service-manager.md#macos-with-homebrew) documents (`runewarp identity init` without `XDG_*`, `RUNEWARP_CONFIG` or `RUNEWARP_IDENTITY_KEY`, as launchd starts it, and a fixture config at `~/.config/runewarp/config.toml`), runs `brew services start`, waits for the Endpoint to log its fixture Service to `$(brew --prefix)/var/log/runewarp.log`, fails if it logged creating its own identity key instead of using the provisioned one, checks the service's log paths, runs `brew services stop`, waits until `brew services info` reports it neither running, loaded nor registered, and checks that it logged a graceful shutdown and kept the identity key. It always stops a service it started and removes only the fixture files it created; a dangling symlink at a default path counts as existing. Each wait and each command gives up after 60 seconds (`RUNEWARP_HOMEBREW_SERVICE_TIMEOUT`), and `brew services stop` after twice that; a timed-out command's process group is killed. `Archive check` also runs `homebrew-head` (`brew install --HEAD`, `--version`, `brew test`, uninstall) on `macos-26` and `ubuntu-26.04` whenever a pull request changes `packaging/homebrew/runewarp.rb.erb` and on a weekly schedule (`23 4 * * 0` UTC).

### AUR packages

`scripts/lib/runewarp/aur.rb` renders PKGBUILDs from `packaging/aur/runewarp-bin/PKGBUILD.erb` and `packaging/aur/runewarp/PKGBUILD.erb` (`./scripts/render-aur-package`) and preflights and publishes updates for both rendered packages and the static `runewarp-git` recipe (`./scripts/publish-aur-package`).

- `runewarp-bin`: `arch=('x86_64' 'aarch64')`, per-arch `x86_64-unknown-linux-gnu` and `aarch64-unknown-linux-gnu` release tarballs with SHA-256 checksums from the release manifest, `depends=('glibc' 'gcc-libs')`, `provides=('runewarp')`, `conflicts=('runewarp' 'runewarp-git')`, `license=('Apache-2.0')`, `url='https://runewarp.com'`. Installs `/usr/bin/runewarp`, `/usr/share/doc/runewarp/{README.md,CHANGELOG.md}`, `/usr/share/licenses/runewarp/LICENSE`, and, for a release that ships them, the tarball's `systemd/` units to `/usr/lib/systemd/system/` (mode 0644). The renderer lists the units from the release commit's contract, so a pre-unit release renders without them.
- `runewarp`: `source=("runewarp::git+https://github.com/runewarp/runewarp.git#commit=<sha>")` pinned to the exact commit the verified signed tag peels to (`sha256sums=('SKIP')`), `makedepends=('cargo' 'git')`, `depends=('glibc' 'gcc-libs')`, `conflicts=('runewarp-bin' 'runewarp-git')`, `options=('!lto')`. `prepare()` runs `cargo fetch --locked --target "$(rustc -vV | sed -n 's/host: //p')"`, `build()` sets `RUNEWARP_BUILD_COMMIT=<sha>` and runs `cargo build --frozen --release`, `check()` runs `./target/release/runewarp --version`, and `package()` installs the same files as `runewarp-bin`, taking the units from `packaging/systemd/` in the source tree.
- `runewarp-git`: static recipe checked into `packaging/aur/runewarp-git/PKGBUILD` with a matching `packaging/aur/runewarp-git/.SRCINFO` regenerated via `makepkg --printsrcinfo`. It sets `source=("runewarp::git+https://github.com/runewarp/runewarp.git#branch=main")`, `sha256sums=('SKIP')`, `arch=('x86_64' 'aarch64')`, `depends=('glibc' 'gcc-libs')`, `makedepends=('cargo' 'git')`, `provides=('runewarp')`, `conflicts=('runewarp' 'runewarp-bin')`, `options=('!lto')`, and the same build/check/package steps as `runewarp`, always installing both `packaging/systemd/` units (setting `RUNEWARP_BUILD_COMMIT="$(git rev-parse HEAD)"` in `build()`). Its `pkgver()` derives a monotonic version from `main` history without relying on `git describe` or tags: the `Cargo.toml` package version with `-` removed (so `0.4.0-dev` becomes `0.4.0dev` and `0.3.0` stays `0.3.0`) followed by `.r<git rev-list --count HEAD>.g<git rev-parse --short=7 HEAD>`.
- Metadata and `.SRCINFO`: all three PKGBUILDs carry `# Maintainer: Runewarp Maintainers <maintainers@runewarp.com>`. Rendered PKGBUILDs (`runewarp-bin` and `runewarp`) set `# Contributor:` from `vars.AUR_ACCOUNT` (default `dtcristo`), while static `packaging/aur/runewarp-git/PKGBUILD` keeps `# Contributor: dtcristo` until edited manually during an account migration. `.SRCINFO` is always generated by `makepkg --printsrcinfo`, never in Ruby.
- Ownership preflight and SSH pinning: `./scripts/publish-aur-package` queries `https://aur.archlinux.org/rpc/v5/info?arg[]=<pkg>` and requires `Maintainer` to equal `AUR_ACCOUNT`; an absent package is rejected unless `--allow-create` (initial go-live) or `--skip-if-absent` (automated `runewarp-git` push guard) is passed. Workflows pass `--allow-create` only when a manual `workflow_dispatch` of `Publish` or `AUR runewarp-git` sets the `allow_create` input; release events and scheduled runs never do. SSH operations verify the pinned ED25519 host key fingerprint (`SHA256:RFzBCUItH9LZS0cKB5UE6ceAYhBD5C8GeOBip8Z11+4`) and connect with `-F /dev/null`, `GlobalKnownHostsFile=/dev/null`, `HostKeyAlgorithms=ssh-ed25519`, `StrictHostKeyChecking=yes`, `IdentitiesOnly=yes`, and `BatchMode=yes`, preventing `makepkg --printsrcinfo` from inheriting `AUR_SSH_PRIVATE_KEY` or seeing temporary key files.
- Change detection and version ordering: publish compares every tracked file in the AUR repo (`PKGBUILD` and `.SRCINFO`, failing closed on unexpected tracked files), skips committing when nothing changed, bumps `pkgrel` (and regenerates `.SRCINFO`) for same-version packaging-only changes, resets `pkgrel=1` (or the static recipe's `pkgrel`) for higher versions, and refuses any lower version (using Pacman `vercmp` semantics including `epoch`) in both dry-run and real mode.
- Pre-publish and PR checks: `Release` (tag push and rehearsal) and `Archive check` (PRs touching release automation, packaging, or build inputs) run `aur-candidate` on `ubuntu-26.04` in digest-pinned `archlinux:base-devel` as a non-root `builder` user (`makepkg --printsrcinfo`, `namcap` on PKGBUILDs and built packages, `aarch64` checksum and `.SRCINFO` check, `x86_64` build, install `runewarp-bin`, exact `--version`, installed units byte-equal to the release commit's `packaging/systemd/` or absent for a pre-unit release, standalone removal of `runewarp-bin` with its units gone, reinstall, conflict-replace swap to `runewarp`, the same checks again, and uninstall with the units gone). `github-release` waits on `aur-candidate`. `namcap` errors fail every AUR check; its warnings are printed and accepted. The built packages raise three, all about the binary rather than the units: an unused `ld-linux` shared library (the ELF interpreter), `libgcc` implicitly satisfied by `gcc-libs`, and `gcc-libs` possibly unneeded (it is, for `libgcc_s.so.1`).
- `AUR runewarp-git` workflow (`.github/workflows/aur-git.yml`): triggers on pull requests and `main` pushes touching `packaging/aur/runewarp-git/**`, `packaging/systemd/**`, `Cargo.toml`, `Cargo.lock`, `build.rs`, `scripts/lib/runewarp/aur.rb`, `scripts/publish-aur-package`, or `.github/workflows/aur-git.yml`, plus weekly schedule (`37 4 * * 0` UTC) and `workflow_dispatch` (input `allow_create`, boolean, default `false`). Its `validate` job runs without secrets or the `release` environment in digest-pinned `archlinux:base-devel`: it checks `packaging/aur/runewarp-git/.SRCINFO` for drift against `makepkg --printsrcinfo`, runs `namcap` on the PKGBUILD, builds from the checked-out commit via a builder-owned local bare repo, runs `namcap` on the built package, installs it, checks `/usr/bin/runewarp --version`, doc/license files and that both installed units match `packaging/systemd/`, and uninstalls, requiring the units to be gone. Its separate `publish` job runs only after `validate` succeeds on `refs/heads/main` (`push`, `schedule`, or `workflow_dispatch` from `main`), attaches to `environment: release` under the shared `publish-aur` concurrency group (`cancel-in-progress: false`), and runs `./scripts/publish-aur-package --package runewarp-git --skip-if-absent` (or `--allow-create` when a `workflow_dispatch` sets `allow_create=true`) so it skips cleanly until one-time go-live (#403) creates the package and pushes only when tracked recipe files change.

### Native release archives

`Release` builds one archive per advertised target from `gate.release_commit`, through the shared `Release archives` workflow:

| Target | Runner | Builder |
| --- | --- | --- |
| `x86_64-unknown-linux-gnu` | `ubuntu-26.04` | digest-pinned `rust:1.95.0-bullseye` container |
| `aarch64-unknown-linux-gnu` | `ubuntu-26.04-arm` | the same multi-arch container |
| `x86_64-unknown-linux-musl` | `ubuntu-26.04` | digest-pinned `rust:1.95.0-alpine` container |
| `aarch64-unknown-linux-musl` | `ubuntu-26.04-arm` | the same multi-arch container |
| `aarch64-apple-darwin` | `macos-26` | Rust 1.95.0 through `rustup`, `MACOSX_DEPLOYMENT_TARGET=11.0` |

Each build job checks out the release commit by SHA, runs `./scripts/release-archives check-source` to assert the full SHA, the Cargo version and the `Cargo.lock` SHA-256 that the gate recorded, then runs `cargo build --locked --release --bin runewarp` with `RUNEWARP_BUILD_COMMIT` set. On Linux only the build runs inside the container; checkout, Ruby scripts and artifact actions run on the host. The bullseye builder sets the glibc 2.31 floor. Its OS is past Debian LTS, which is acceptable because it only supplies the link-time glibc; review its digest, like the `Dockerfile` digests, each release. The Alpine builder's host target is `*-unknown-linux-musl`, so its native build links statically against musl, with musl's own allocator. AWS-LC compiles from C with the image's own `gcc` and `musl-dev` (the step fails if `apk info -e` can't find them; nothing is installed at build time), and `aws-lc-sys` uses its universal pregenerated bindings, so no bindgen or libclang is needed. Builds use no cache.

Then:

1. `./scripts/release-archives smoke` runs the binary on its native runner and requires the exact `--version` line (`runewarp X.Y.Z` for stable versions, plus the 12-character commit for `-dev` builds) and a usage line from `--help`. On macOS it also requires `lipo -archs` to report only `arm64`, `codesign -v` to pass (the linker's ad hoc signature; the binary is not notarized) and `vtool -show-build` to report `minos 11.0`.
2. Each binary is uploaded as `release-binary-<target>`. Each musl build job then runs the controlled-link key exchange and Managed-session integration tests (`cargo test --locked --release --test controlled_link_key_exchange --test managed_session_downlink`) in the same Alpine builder, proving X25519MLKEM768 negotiation and rejection of classical-only peers on musl. The tests run after the upload, so their build can never replace the shipped binary.
3. `smoke-linux` runs `./scripts/release-archives smoke-images --target <target>` on each Linux target's native runner. A glibc binary runs `--version` and `--help` in clean `debian:11` (the glibc floor), `debian:13`, `ubuntu:26.04`, `rockylinux/rockylinux:9` and `fedora:latest` images; a static musl binary in clean `alpine:3.23` and `debian:11` images. Each musl leg then runs `./scripts/release-archives smoke-tunnel`, which copies the binary into a clean `alpine:3.23` container (`docker cp`, no bind mounts), uses it to create an Endpoint identity and a self-signed Relay certificate, starts a Relay and an Endpoint that dials `relay.test` (resolved through `/etc/hosts` by musl), and requires a Visitor `curl` to `https://app.test/` to reach a local TLS backend over the Tunnel and the Relay to log the Endpoint identity.
4. One `Verify release archives` job on `ubuntu-26.04` runs once the builds and distro smoke tests pass. It requires exactly the binaries of the version's [release generation](#release-generations), installs nFPM pinned by version and SHA-256 (`NFPM_VERSION` / `NFPM_SHA256`), packages the archives and Linux `.deb`/`.rpm` packages with `./scripts/release-archives package` using `packaging/nfpm.yaml`, checks the entire file set with `./scripts/release-archives verify`, and uploads the set as one artifact.
5. `smoke-packages` runs per Linux architecture (`ubuntu-26.04` and `ubuntu-26.04-arm`) after `verify`. It downloads the verified bundle by `bundle_run_id` and `bundle_artifact_id` (`digest-mismatch: error`), so fresh runs, failed-job reruns and manual-publish reuse all test the exact same bytes. On each architecture, `./scripts/release-archives smoke-packages` installs the `.deb` on `debian:11`, `debian:13` and `ubuntu:26.04`, and the `.rpm` on `rockylinux/rockylinux:9` and `fedora:latest`, checks the exact `--version` and `--help` output and the installed systemd units (mode 0644, `root`/`root`, SHA-256 equal to the release commit's units, or absent for a pre-unit release, and no other `.service` file in the package's own file list from `dpkg-query -L` or `rpm -ql`), uninstalls, and confirms `/usr/bin/runewarp`, `runewarp` on `PATH` and the units are gone. It needs `--repo-root`, a checkout of the release commit.
6. `smoke-systemd` runs per Linux architecture after `verify` and boots systemd in privileged `debian:11` (systemd 247, the oldest supported) and `fedora:latest` containers (`--cgroupns=private`; Debian 11 falls back to `archive.debian.org`). `./scripts/release-archives smoke-systemd` waits up to 90 seconds for systemd to report `running` or `degraded` (printing the container's status and console log if it never does), copies the `.deb` or `.rpm` in with `docker cp` (no bind mounts), installs it, requires both units disabled and inactive, runs `systemd-analyze verify`, provisions an Endpoint identity and a self-signed Relay, and starts both units with `systemctl enable --now`. It then requires a Visitor `curl` through the Relay and Endpoint to reach a local TLS backend, both processes to run as non-root dynamic users with the XDG variables and `0700` state directories, credentials to match their sources, the Relay to log the Endpoint identity, restarts to keep state, stops to end in `Result=success`, and `disable` plus package removal to leave no unit files. The containers' `/` is made `rshared` before systemd starts, as on a real host, so `LoadCredential=` works on systemd 247. A pre-unit release skips the run.
7. `lint-packages` runs `lintian` on both `.deb` packages and `rpmlint` on both `.rpm` packages (`./scripts/release-archives lint-packages`) and fails on any tag not on the accepted list in `scripts/lib/runewarp/package_lint.rb`. Each accepted tag records its reason: the packages deliberately ship the full Apache-2.0 text, a short one-line description, no changelog, man page, signature or stripped binary, and nFPM metadata fields the linters don't know. No unit raises a tag.

Archive and package contract:

- Each archive is `runewarp-<version>-<target>.tar.gz` and holds one directory, `runewarp-<version>-<target>/`, with `runewarp` (mode 0755) and `LICENSE`, `README.md` and `CHANGELOG.md` (mode 0644) from the release commit. Linux archives of a [unit-bearing release](#release-contract-generations) also hold `systemd/` (mode 0755) with `runewarp-endpoint.service` and `runewarp-relay.service` (mode 0644) from `packaging/systemd/`. macOS archives never hold units. Static musl archives hold the same units as the glibc archives; no Linux package is built from them.
- Packaging is deterministic: one Ruby ustar writer on one runner for `.tar.gz` archives (sorted entries, uid and gid 0, `root` user and group names, every mtime and the gzip header time set to the release commit time, and maximum compression; BSD tar is never used; each archive is built twice in memory and compared byte for byte) and pinned nFPM on that same runner for `.deb` and `.rpm` packages (timestamps from the release commit time, fixed RPM build host `runewarp-release`, normalized `root`/`root` ownership and modes; each package is built twice from independently staged inputs and compared byte for byte).
- Package file names follow format conventions: `runewarp_<v>_amd64.deb`, `runewarp_<v>_arm64.deb`, `runewarp-<v>-1.x86_64.rpm`, and `runewarp-<v>-1.aarch64.rpm`. A `-dev` version maps to `~dev`, and the RPM release number (`1`) is set for RPM only.
- Each package holds only `/usr/bin/runewarp` (0755), `README.md`, `CHANGELOG.md` (under `/usr/share/doc/runewarp/`), the license (`/usr/share/doc/runewarp/copyright` for `.deb`, `/usr/share/licenses/runewarp/LICENSE` for `.rpm`), and, for a unit-bearing release, `/usr/lib/systemd/system/runewarp-endpoint.service` and `runewarp-relay.service`, all mode 0644 and owned by `root`/`root`. The units are plain files, not config files, and install disabled: packages carry no maintainer scripts, scriptlets, triggers, users or config files, so nothing enables, starts or stops a unit.
- Package dependencies come from each Linux binary's `DT_NEEDED` entries and symbol versions: `libc6 (>= 2.31)` (`.deb`) / `glibc >= 2.31` (`.rpm`), plus `libgcc-s1` (`.deb`) / `libgcc` (`.rpm`) when `libgcc_s.so.1` is needed.
- Package headers carry maintainer/packager `Runewarp Maintainers <maintainers@runewarp.com>`, homepage `https://runewarp.com`, license `Apache-2.0`, the `Cargo.toml` description, and section `net` (configured in `packaging/nfpm.yaml`). Packages are not GPG-signed; integrity comes from the SHA-256 manifest and SLSA build provenance attestations.
- The manifest is `runewarp-<version>-sha256sums.txt` in `sha256sum` format, sorted by file name, covering every archive and package of the release generation. The release file set is those assets plus the manifest.

#### Release generations

`ReleaseArchives::GENERATIONS` in `scripts/lib/runewarp/release_archives.rb` lists which targets a release ships, keyed by the first version that ships them, and `ReleaseArchives::TARGET_SPECS` declares each target's platform, libc kind (`macos`, `glibc` or `musl_static`) and Linux package formats (`.deb` and `.rpm`, or none):

| Generation | Versions | Archives | Packages | Release file set |
| --- | --- | --- | --- | --- |
| `pre_musl` | v0.3.0 and earlier | `aarch64-apple-darwin`, `aarch64-unknown-linux-gnu`, `x86_64-unknown-linux-gnu` | `.deb` and `.rpm` for both glibc targets | 3 archives, 4 packages and the manifest (8 files) |
| `musl` | 0.4.0 and later, including `0.4.0-dev` | the above plus `aarch64-unknown-linux-musl` and `x86_64-unknown-linux-musl` | the same four; musl targets ship archives only | 5 archives, 4 packages and the manifest (10 files) |

Packaging, `verify`, draft staging, `verify-release` and published verification all pick the generation from the release version, never from the workflow's checkout, so `Publish` recovery from `main` for v0.3.0 still checks v0.3.0's own set, and a missing or extra file still fails within each generation. A new target adds a generation. Homebrew renders from its own fixed three-target list (`Homebrew::TARGETS`) and the AUR from its two glibc targets, so neither changes when a generation adds archives. The `Release archives` build matrix pins the newest generation's targets; the workflow contract test fails if the two drift.

`verify` checks ELF properties by libc kind: glibc binaries as described below; static musl binaries must report the expected ELF machine, no program interpreter (`PT_INTERP`) and no `NEEDED` shared library, so a dynamically linked musl binary fails the release.

#### Release contract generations

`scripts/lib/runewarp/release_contract.rb` decides which contract a release follows from its own source tree, never from the workflow's checkout, so recovery from `main` for an older release still verifies against what that release shipped:

- `base`: no `packaging/systemd/` and a Cargo version before 0.4.0. Archives and packages hold no units, and verification rejects any that appear. A source at 0.4.0 or later (including `0.4.0-dev`) without `packaging/systemd/` fails, so losing the directory can't pass as an older release.
- `systemd_units`: `packaging/systemd/` holds exactly the two units. Linux archives and packages carry them, and verification requires them byte for byte. A directory with a missing or extra file fails before packaging or verification.

Every check that depends on units (packaging, `verify`, `smoke-packages`, `smoke-systemd`, AUR rendering and candidate checks, and published verification) takes the generation from a checkout of the release commit (`--repo-root`). Future additions to the release contract extend this module with a new generation.

`verify` requires every file of the release generation, recomputes the manifest, reads each archive's entries, names, modes, ownership, mtimes, docs and units (finding the binary by path and rejecting a missing, extra or changed entry), requires a fresh packaging of the archive's own binary to give the identical tar stream, extracts it with `tar` and requires `runewarp` to be mode 0755, and runs the extracted `x86_64-unknown-linux-gnu` binary for the exact `--version` line. For both glibc binaries `readelf` must report the expected ELF machine (`Advanced Micro Devices X86-64` or `AArch64`), the glibc interpreter (`/lib64/ld-linux-x86-64.so.2` or `/lib/ld-linux-aarch64.so.1`), only glibc and `libgcc_s` `NEEDED` libraries, and no `GLIBC_*` symbol version above 2.31. For all four `.deb` and `.rpm` packages, `verify` checks every header field, dependencies derived from `DT_NEEDED`, full file list, owners, modes, doc, license and unit bytes, the absence of maintainer scripts and triggers, and byte equality between the extracted `/usr/bin/runewarp` and the verified archive binary for that architecture.

#### Byte reuse

The verified set is uploaded once, as `release-archives-vX.Y.Z` with 90-day retention, and every later step uses those exact bytes. Before the build, the gate runs `./scripts/release-archives resolve-reuse`, which lists artifacts with that name and counts only those from this repository's own `.github/workflows/release.yml` `push` run for the tag at the release commit:

- a first tag run finds none and builds
- a rerun of the tag run, failed jobs or all jobs, finds its own earlier upload and reuses it
- post-publish recovery runs through `.github/workflows/publish.yml` from the published GitHub Release assets rather than reusing Actions artifacts
- if the matching artifact has expired, the run fails: the tested bytes are gone, so the version needs a new tag rather than a rebuild

When reusing, the build and distro smoke jobs are skipped, and `Verify release archives` downloads the artifact by run and artifact ID, failing on any digest mismatch, and verifies it again. Without a reuse decision from the gate, `Verify release archives` first runs `./scripts/release-archives current-bundle`, which reuses a set that an earlier attempt of the same run already uploaded; a failed-job rerun keeps the gate's old decision, and the name can't be uploaded twice. Rehearsal and pull request runs upload under other names, so their bytes can't be reused for a release.

Tag pushes and dispatches share one concurrency group, `release-vX.Y.Z`, so two runs for one version never overlap.

#### Archive attestation

`archive-attest` runs only for tag pushes, after `docker-candidate` reports a verified signature. It is the only job with `attestations: write` and, beside `docker-candidate`, the only one with `id-token: write`. It downloads the verified set by run and artifact ID, writes `runewarp-X.Y.Z-image.txt` containing the signed candidate image ref, and runs `actions/attest`, pinned to a SHA, for SLSA build provenance on each archive, `.deb` package, `.rpm` package, the manifest, and `runewarp-X.Y.Z-image.txt`. The provenance binds every one of these files to `.github/workflows/release.yml` at `refs/tags/vX.Y.Z` and the release commit.

#### Draft GitHub Release

GitHub Releases in this repository are immutable once published: assets lock at publication. `github-release` therefore only ever stages a draft. It runs after the crate dry-run, the archives and package install smoke, `homebrew-candidate`, `aur-candidate`, the verified candidate Docker signature, and the attestations. It downloads the verified set, writes `runewarp-X.Y.Z-image.txt`, renders the notes with `--with-archives --image-digest`, and runs `./scripts/stage-github-release --assets-dir`, which:

1. requires every asset of the tag's [release generation](#release-generations) (its archives, four packages and the manifest) plus `runewarp-X.Y.Z-image.txt`, and runs `gh attestation verify` on each with `--signer-workflow runewarp/runewarp/.github/workflows/release.yml`, `--source-ref refs/tags/vX.Y.Z` and `--source-digest <release commit>`, before it changes anything
2. lists releases to find an existing release for `vX.Y.Z` or a matching `untagged-*` draft, because the tag lookup never returns drafts, and fails on any listing error instead of treating it as an absent release
3. verifies that remote `refs/tags/vX.Y.Z` is a signed annotated tag object peeling to the run's release commit before creating a draft, before any `untagged-*` binding repair, and at final acceptance; a missing, lightweight, unsigned, or moved tag fails staging
4. creates an absent draft through `POST repos/<repo>/releases` with `draft: true`, `tag_name` set to `vX.Y.Z`, `target_commitish` set to the release commit, and empty notes, keeps the returned release id, and re-reads it by `GET repos/<repo>/releases/{id}` with bounded retries; if the create call's response is lost, staging lists releases with bounded retries to adopt any matching draft and fails without issuing a second create if none appears
5. uploads each missing asset by draft id, skips one whose GitHub `digest` matches the local SHA-256, and fails on a mismatch without touching it; versioned assets are never overwritten
6. deletes an empty (0-byte) `starter` asset left by a failed upload and retries by re-reading the draft by id, up to three attempts per asset; any other asset that isn't fully uploaded fails staging and is left for the maintainer
7. at final acceptance, re-reads the draft by id, requires `draft == true` and `tag_name == vX.Y.Z` (PATCHing an `untagged-*` binding to `vX.Y.Z` once after re-verifying the remote tag and re-checking by id, failing on any other binding), requires every asset to be uploaded with the matching digest, re-verifies remote tag binding immediately before mutating, and only then writes the title and notes, so the archive and package install block never sits on a draft that lacks any asset

A release that is already published gets only its title and notes refreshed when it holds every asset with the matching digest; otherwise staging fails, because the missing assets can never be added. `--notes-only` refreshes the title and notes of an existing release without assets or attestations, for releases that predate archives such as `v0.2.0`; it never creates a release.

The draft stays unpublished until the maintainer completes the pre-publish checklist (exact-candidate Managed smoke matched to draft id, tag commit, and candidate image digest, `sha256sum -c` on every archive and package, and `gh attestation verify` on every asset) and publishes it, which triggers `Publish` to promote Docker tags, publish the crate, and run `verify-published` automatically (see [Draft release and publication](release-guide.md#draft-release-and-publication)).

Release notes list the release generation's archives, each with its platform and libc requirement (macOS 11.0, glibc 2.31, or static musl for any distribution including Alpine), the `.deb` and `.rpm` packages with install commands, the manifest and the `sha256sum` and `gh attestation verify` commands only when rendered with `--with-archives`, which only the staging job passes.

#### Archive check

`Archive check` runs on pull requests that change `.github/workflows/archives.yml`, `.github/workflows/archive-check.yml`, `.github/workflows/release.yml`, `.github/workflows/publish.yml`, `packaging/nfpm.yaml`, `packaging/systemd/**`, `packaging/homebrew/runewarp.rb.erb`, `packaging/aur/runewarp-bin/PKGBUILD.erb`, `packaging/aur/runewarp/PKGBUILD.erb`, `scripts/release-archives`, `scripts/stage-github-release`, `scripts/render-release-notes`, `scripts/render-homebrew-formula`, `scripts/publish-homebrew-tap`, `scripts/render-aur-package`, `scripts/publish-aur-package`, `scripts/verify-published-packages`, `scripts/lib/runewarp.rb`, `scripts/lib/runewarp/publish_release.rb`, `scripts/lib/runewarp/release_archives.rb`, `scripts/lib/runewarp/release_contract.rb`, `scripts/lib/runewarp/systemd_smoke.rb`, `scripts/lib/runewarp/tunnel_smoke.rb`, `scripts/lib/runewarp/package_lint.rb`, `scripts/lib/runewarp/release_assets.rb`, `scripts/lib/runewarp/release_docs.rb`, `scripts/lib/runewarp/image_lineage.rb` (the expected `--version` line), `scripts/lib/runewarp/homebrew.rb`, `scripts/lib/runewarp/homebrew_service_smoke.rb`, `scripts/smoke-homebrew-service`, `scripts/lib/runewarp/aur.rb`, `Cargo.toml`, `Cargo.lock` or `build.rs`. It describes the pull request's merge commit with `./scripts/release-archives describe-source`, runs the full `Release archives` workflow (including package building, verification, linting, per-architecture install smoke and the live systemd run) uploading the verified set as `pr-archives` for seven days, runs `homebrew-candidate` against those local archives on all three targets, runs `aur-candidate` in `archlinux:base-devel` against the local archives and PR commit, and runs `homebrew-head` on `macos-26` and `ubuntu-26.04` when `packaging/homebrew/runewarp.rb.erb` changed. Weekly (`23 4 * * 0` UTC) it describes `main` and runs the full `Release archives` workflow for it, the static musl builds, hybrid key exchange tests and Tunnel smokes included, plus `homebrew-head`. It has only `contents: read` and `actions: read`, uses no secrets, and attests and publishes nothing.

Coverage gap: pull requests that change only `src/**` or `tests/**` don't trigger `Archive check`, so CI never builds the static musl targets before they merge. A change that breaks only musl surfaces in the next weekly run, or at the latest in the release rehearsal.

### crates.io publishing pause

`PUBLISHING_PAUSE_REASON` in `scripts/lib/runewarp/crates_io.rb` is the single crates.io pause switch. Publishing is currently paused because Core depends on `h3`, `h3-quinn` and `h3-webtransport` through an exact git pin to the [`runewarp/h3` fork](https://github.com/runewarp/h3), following [#253](https://github.com/runewarp/runewarp/issues/253); `cargo publish` rejects git dependencies.

While the switch holds a reason string:

- `./scripts/check-distribution package-readiness` prints a one-line `skipped:` reason instead of running `cargo publish --dry-run`, then runs `cargo metadata --format-version 1 --locked` and fails if any package has a git source other than the allowlisted `h3`, `h3-quinn`, `h3-webtransport`, and `h3-datagram` from `https://github.com/runewarp/h3`; upstream `hyperium/h3` and every other git repository are rejected, even for those crate names
- the `crate-release` job runs `./scripts/check-crates-io-publishing`, which prints the same reason and writes `paused=true`; the `Publish crate to crates.io` and `Rehearse crate publish` steps are skipped on that output
- release-notes rendering omits `cargo install --version <version> runewarp` while paused, keeping Nix, `cargo install --git`, and Docker commands
- the crates.io existence probe, release metadata, release summary, Docker promotion, and GitHub Release steps run unchanged

When the switch is `nil`, `check-crates-io-publishing` writes `paused=false`, package readiness runs only `cargo publish --dry-run`, and the release publish steps run as described above. The maintainer procedure for resuming is in [the release guide](release-guide.md#cratesio-publishing-pause).

## Docker tag retention

`.github/workflows/prune-docker-tags.yml` (`Prune Docker tags`) prunes old Docker Hub commit tags in `runewarp/runewarp` through `./scripts/prune-docker-commit-tags`.

- Triggers: weekly `schedule` (`17 3 * * 0` UTC) and `workflow_dispatch` with boolean input `delete` (default `false`).
- Candidate selection: only tags matching `^[0-9a-f]{12}(-amd64|-arm64)?$` whose `tag_last_pushed` is strictly older than 90 days are eligible; tags with a missing or invalid `tag_last_pushed` are kept. Listing paginates the Docker Hub tags API.
- Protection rules: a tag is never deleted if its index digest or any of its platform manifest digests belongs to `:main`, any version tag (`X.Y.Z`, `X.Y`, `X`, `latest`), any digest recorded in a published release's `runewarp-X.Y.Z-image.txt`, any legacy published release's `X.Y.Z` tag (such as `v0.3.0`), any live draft release's candidate digest (`runewarp-X.Y.Z-image.txt`, with draft-body digest fallback), or any platform manifest inside those protected indices. When Docker Hub omits `images` platform metadata (or a recorded release digest is untagged on Docker Hub), the script resolves platform digests from the OCI registry for both protected tags/records and candidate tags; if candidate resolution fails or is inconclusive, the candidate tag is kept.
- Fresh recheck (double-read): before each tag deletion, the script resolves all protection inputs (GitHub releases and image records, Docker Hub tags, and registry platform fallbacks) into a snapshot, then re-reads the moving inputs (GitHub releases/drafts and `:main` + version tag digests) after it; it deletes only if the candidate is unprotected in the snapshot and the re-read matches, otherwise it skips and keeps the tag with the reason.
- Report-only by default and gating: `prune-report` runs on `workflow_dispatch` when `delete` is `false` and on `schedule` whenever repository variable `DOCKER_PRUNE_DELETE != 'true'`. It does not attach to the `release` environment and uses no Docker Hub credentials. `prune-delete` runs in `environment: release` under concurrency group `prune-docker-tags` (`cancel-in-progress: false`) only when `workflow_dispatch` sets `delete: true` or `schedule` sees `vars.DOCKER_PRUNE_DELETE == 'true'`. `./scripts/prune-docker-commit-tags --delete` is restricted to the trusted workflow (`GITHUB_ACTIONS == 'true'` with `contents: write`, `GITHUB_TOKEN`, `DOCKER_USERNAME`, and `DOCKER_PRUNE_TOKEN`) and fails clearly before listing or deleting otherwise; report-only mode remains usable locally.
- Permissions: workflow-level permissions default to `contents: read`, and both jobs request `contents: write` specifically because `GITHUB_TOKEN` with `contents: read` silently omits draft releases from `GET /repos/{owner}/{repo}/releases`. No other permissions are granted.

## Workflow boundaries

The workflow keeps GitHub-specific orchestration and publish-job boundaries in YAML. Repo-owned Ruby entry points keep the rules and reusable adapters:

- `scripts/lib/runewarp/release_metadata.rb` owns stable release-tag parsing, main-image commit-tag derivation, and derived release metadata, and `scripts/resolve-release-metadata` is the GitHub Actions adapter that writes those results into the gate job environment and outputs
- `scripts/lib/runewarp/docker_hub.rb` owns Docker Hub tag URL resolution, HTTP status lookups, paginated tag listing, Docker Hub login/tag deletion, and OCI manifest digest lookup; `scripts/check-docker-hub-tag` prints a tag's existence, `scripts/check-distribution docker-registry-tag-absent` reuses the same lookup seam for local distribution checks, and release promotion uses it to decide whether the version tag exists
- `scripts/lib/runewarp/docker_prune.rb` owns the 90-day commit-tag retention policy, protection-set construction (including draft releases and platform manifests), fresh per-delete rechecking, and plain-text reporting; `scripts/prune-docker-commit-tags` is its CLI adapter
- `scripts/lib/runewarp/image_lineage.rb` owns digest-pinned image lineage: index platform digests, provenance verification, `main`-image signing (`sign-main`), candidate verification and signing, rehearsal dry-run comparison, post-publish tag promotion with floating-alias ownership checks, and post-publish Docker tag verification; `scripts/release-docker-image` is its CLI adapter
- `scripts/lib/runewarp/publish_release.rb` owns published-release verification and dispatch target validation; `scripts/verify-published-release` is its CLI adapter
- `scripts/lib/runewarp/homebrew.rb` owns Homebrew formula rendering from `packaging/homebrew/runewarp.rb.erb` and tap publication (version-order refusal, unchanged-content skip, dry-run diff, and empty-tap bootstrap); `scripts/render-homebrew-formula` and `scripts/publish-homebrew-tap` are its CLI adapters
- `scripts/lib/runewarp/homebrew_service_smoke.rb` owns the live `brew services` test of the macOS Endpoint service; `scripts/smoke-homebrew-service` is its CLI adapter
- `scripts/lib/runewarp/aur.rb` owns AUR PKGBUILD rendering from `packaging/aur/runewarp-bin/PKGBUILD.erb` and `packaging/aur/runewarp/PKGBUILD.erb`, static `packaging/aur/runewarp-git` publishing, AUR RPC ownership preflight (including `--allow-create` and `--skip-if-absent`), ED25519 host-key pinning, `makepkg --printsrcinfo` invocation, and AUR git publication (`pkgrel` bumps, downgrade refusal, dry-run diff); `scripts/render-aur-package` and `scripts/publish-aur-package` are its CLI adapters
- `scripts/lib/runewarp/release_docs.rb` owns changelog and version validation plus changelog-driven release-body rendering
- `scripts/lib/runewarp/release_gates.rb` owns rehearsal/tag gate validation
- `scripts/lib/runewarp/crates_io.rb` owns the crates.io pause switch and the git-dependency allowlist, `scripts/check-crates-io-publishing` is the workflow adapter for the pause output, and `scripts/check-distribution package-readiness` applies the allowlist while paused
- `scripts/lib/runewarp/workflow_helpers.rb` owns the GitHub API (including check-producer verification and the trusted `Images` run and digest lookup behind `scripts/resolve-images-lineage`), crates.io API, digest-pinned `Images` manifest merge, and release-summary helpers that the workflows shell out to through Ruby entry points
- `scripts/lib/runewarp/release_archives.rb` owns the archive and Linux package contract: release targets and generations, source checks, deterministic archive and nFPM `.deb`/`.rpm` packaging, the manifest, native, distro and package-install smoke tests, ELF checks, full set verification, byte-reuse lookup and post-publication verification; `scripts/release-archives` and `scripts/verify-published-packages` are its adapters
- `scripts/lib/runewarp/release_contract.rb` owns release contract generations: which release-owned files, currently the systemd units, a release source ships
- `scripts/lib/runewarp/systemd_smoke.rb` owns the live systemd run of the packaged units in booted distro containers; `./scripts/release-archives smoke-systemd` is its adapter
- `scripts/lib/runewarp/tunnel_smoke.rb` owns the live Tunnel run of a static musl binary in a clean Alpine container; `./scripts/release-archives smoke-tunnel` is its adapter
- `scripts/lib/runewarp/package_lint.rb` owns `lintian` and `rpmlint` runs and the accepted-tag list with reasons; `./scripts/release-archives lint-packages` is its adapter
- `scripts/lib/runewarp/release_assets.rb` owns the draft GitHub Release state machine; `scripts/stage-github-release` is its adapter
- native per-architecture Docker publication and the final manifest merge still live in `Images` because runner selection, registry login, smoke ordering, and trusted artifact publication are GitHub-hosted orchestration concerns
- post-publish distribution-path probes live primarily in `Images`, while `Release` re-probes the source amd64 image's exact `--version` output by digest to confirm it carries the gated version; the recorded `Images` digest ties the lineage to the tagged commit

## Cache boundaries

The repository uses cache scope as part of the automation trust boundary:

- Rust CI caches are keyed separately for pull requests and trusted `main` pushes
- CI Docker builds use Buildx GHA cache scopes that are likewise split between pull requests and trusted `main` pushes
- the trusted `main` Images publish jobs read and refresh the same trusted-`main` Docker cache namespace that trusted `main` CI warms
- release rehearsal and release publish share only the release-scoped caches for the selected stable tag
- release jobs do not consume PR artifacts and do not rebuild Docker images
- archive builds use no cache, and release runs reuse only verified archives from their own tag run

## Release environment and secrets

The trusted `Images` publish and merge jobs (including pushing the `main` cosign `.sig` tag with `id-token: write` on `merge`), `Release`'s `docker-candidate` job (for pushing the release cosign `.sig` tag), `Publish`'s real `docker`, `crates`, `homebrew`, and `aur` jobs, `AUR runewarp-git`'s `publish` job, and `Prune Docker tags`'s `prune-delete` job run in the GitHub `release` environment. Dry runs (`Release` rehearsal, `Publish` with `dry_run=true`, `AUR runewarp-git`'s `validate` job, and `Prune Docker tags`'s `prune-report` job) never attach to the `release` environment and never receive publication credentials. The workflows expect:

| Secret / Variable | Purpose |
| --- | --- |
| `CARGO_REGISTRY_TOKEN` | `cargo publish` authentication for crates.io |
| `DOCKER_USERNAME` | Docker Hub login username for trusted main-image publication, stable-tag promotion, and commit-tag pruning |
| `DOCKER_TOKEN` | Docker Hub access token for trusted main-image publication, stable-tag promotion, and pushing Sigstore signatures |
| `DOCKER_PRUNE_TOKEN` | Docker Hub access token (Read, Write, Delete) for deleting expired commit tags in `Prune Docker tags` |
| `TAP_APP_ID` (variable) | GitHub App ID for minting short-lived installation tokens for `runewarp/homebrew-tap` |
| `TAP_APP_PRIVATE_KEY` | GitHub App private key for `actions/create-github-app-token` in `Publish`'s `homebrew` job |
| `AUR_ACCOUNT` (variable, default `dtcristo`) | Expected AUR package maintainer account for RPC ownership preflight and PKGBUILD `# Contributor:` line |
| `AUR_SSH_PRIVATE_KEY` | SSH private key for pushing `runewarp-bin`, `runewarp`, and `runewarp-git` to `ssh://aur@aur.archlinux.org/<pkg>.git` in `Publish`'s `aur` job and `AUR runewarp-git`'s `publish` job |

For dress rehearsals, the workflow still rehearses the crate publish path unless crates.io publishing is paused, and builds and verifies archives, but it does not push to registries, promote Docker tags, sign images, attest archives, or mutate the GitHub Release.

The archive build, smoke and verify jobs need no secrets and run outside the `release` environment with `contents: read` and `actions: read`. Archive attestation uses the workflow's OIDC token, and draft staging uses `contents: write` and `attestations: read`.

Before the first real tag release, the `release` environment should allow rehearsal dispatches, manual publish dispatches, and stable `v*` tags. The repo-owned gate still keeps real publish paths constrained to commits already reachable from `origin/main`.

## Docker release contract

- trusted main images are published for `linux/amd64` and `linux/arm64`
- the `Images` workflow first publishes per-architecture commit tags, smoke tests each one by digest on its native architecture, then merges those exact digests into the trusted `main` and bare commit-tag lineage
- published tags are `X.Y.Z`, `X.Y`, `X`, and `latest`
- trusted main tags are mutable `main` plus the bare 12-character commit tag
- trusted per-architecture tags are bare 12-character commit tags with `-amd64` and `-arm64` suffixes
- the workflows never rely on Docker Hub refusing to overwrite a tag; they pin digests and check content instead
- if the bare release tag `X.Y.Z` already exists, a manual publish rerun validates it against the verified lineage and never moves it
- stable public Docker tags are created by promoting the verified index digest recorded by the trusted `Images` run
- `latest` only moves on stable releases
- merged `main` indices are signed keylessly with Sigstore by `Images` (`images.yml@refs/heads/main`), and released indices are signed keylessly with Sigstore by `Release` (`release.yml@refs/tags/<tag>`) before the GitHub Release is staged
- commit tags (`<12-char>` and `<12-char>-amd64`/`-arm64`) stay mutable and are pruned after 90 days by `Prune Docker tags` unless referenced by `:main`, a version tag, a published release, or a live draft release; tag immutability applies only to `X.Y.Z` version tags
- base images stay pinned by digest in `Dockerfile`; refreshing those digests is an intentional release-prep review step
