# Release automation

This is the canonical automation contract for CI, publication gates, trust and cache boundaries, secrets, and artifact lineage. For human release actions and recovery decisions, use [`release-guide.md`](release-guide.md); this document does not repeat that runbook.

## CI coverage

The repository now uses five top-level workflows and one shared workflow:

- `CI` validates source changes on pull requests and `main` pushes without publishing trusted artifacts.
- `Nix` builds and smoke-tests the first-party Nix flake on `x86_64-linux`, `aarch64-linux`, and `aarch64-darwin` on every push to `main` and on pull requests that touch the flake or Rust build inputs (see [Nix workflow](#nix-workflow)).
- `Images` runs only after a successful `CI` workflow completion for a push to `main`, publishes the trusted `main` image lineage by digest, smoke tests that published lineage on both release architectures, and records the merged index digest on its aggregate `Images` job.
- `Release` promotes one already-published trusted `main` image lineage into stable Docker tags for a signed stable tag, builds, verifies, install-tests, attests and stages the [native release archives and Linux packages](#native-release-archives) on a draft GitHub Release, and verifies the public Nix tag on all three supported systems.
- `Archive check` runs the shared `Release archives` workflow read-only on pull requests that change release automation, packaging config, or build inputs (see [Archive check](#archive-check)).
- `Release archives` (`.github/workflows/archives.yml`) is the shared `workflow_call` workflow that builds, smoke tests, packages, verifies and install-tests the archives and `.deb`/`.rpm` packages for one source commit. Only `Release` and `Archive check` call it.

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
6. once the merge succeeds, has its aggregate `Images` job write the merged index digest as a notice annotation titled `Image index digest`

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

The `Release` workflow has two entry paths:

- pushing a stable `vX.Y.Z` tag for the real release gate
- `workflow_dispatch` with `mode` plus `release_tag`, where `mode=rehearsal` validates the current `main` candidate without publishing and `mode=publish` runs the current release automation against an existing stable tag

### Signed tag gate

For tag pushes and manual `publish`, the workflow (pinning all tag-push checkouts to the event commit `github.sha` rather than the mutable tag ref):

1. validates release metadata against the selected release source tree
2. verifies that the tagged commit is already reachable from `origin/main`, so release tags cannot publish branch-only commits
3. verifies the SSH-signed tag against `.github/release-allowed-signers`
4. verifies that the tagged commit already has a successful aggregate `CI` check run from the `.github/workflows/ci.yml` push run on `main`, and a successful aggregate `Nix` check run from the `.github/workflows/nix.yml` push run on `main`
5. runs `./scripts/resolve-images-lineage`, which lists this repository's `.github/workflows/images.yml` `workflow_run` runs on `main` named `Images for <tagged commit>`, ignores skipped runs, requires the latest remaining run to have succeeded and recorded one `Image index digest` annotation on its `Images` job, and hands every successful run's recorded digest to the Docker job, newest first, so release cannot promote a lineage whose publish-time smoke failed or never completed. The search covers the newest 1,000 `Images` runs, the most the GitHub API lists for a filtered query
6. renders the changelog-driven release notes preview
7. checks whether crates.io publishing is paused and whether the crates.io version already exists; if either is true, the real publish step is skipped, otherwise it publishes the crate
8. runs `./scripts/release-docker-image`, which picks the newest recorded digest for a first release, or, when `X.Y.Z` already exists, the recorded digest that `X.Y.Z` points at exactly (failing if it points at any other index), then reads that index, requires exactly one `linux/amd64` and one `linux/arm64` image manifest, verifies both architectures' provenance (see [Image provenance](#image-provenance)), and probes the amd64 image by digest for exactly the `runewarp X.Y.Z` line of the gated version. Stable binaries print no commit, so the probe checks only the version; the image is tied to the release commit by the recorded digest of the trusted `Images` run, with provenance as a consistency check
9. unless `X.Y.Z` already exists, checks with `docker buildx imagetools create --dry-run` that promotion would publish exactly that digest, promotes it to the public Docker tags `X.Y.Z`, `X.Y`, `X`, and `latest` without rebuilding either architecture, and fails unless `X.Y.Z` then resolves to exactly that digest
10. treats an existing `X.Y.Z` that points at an index no successful `Images` run recorded as a spent version
11. looks up the cosign signature tag `sha256-<hex>.sig` for that digest on Docker Hub; when Docker Hub confirms it is missing, signs the digest keylessly with Sigstore; when it exists, requires it to verify for the expected [release identity](#release-signature-identity); any other lookup answer fails; and finishes by verifying the expected identity
12. builds, verifies and install-tests the [native release archives and Linux packages](#native-release-archives) from the gated release commit in parallel with the crates.io job; Docker promotion in steps 8 to 11 waits for the entire archive pipeline, including package install smoke
13. after the Docker job reports a verified signature, attests the archives, `.deb` and `.rpm` packages and manifest, then stages all eight assets on a draft GitHub Release, which it never publishes (see [Draft GitHub Release](#draft-github-release))
14. on tag pushes, runs `nix-tag-check` in parallel after the gate passes, executing `nix run github:runewarp/runewarp/vX.Y.Z -- --version` on `x86_64-linux`, `aarch64-linux`, and `aarch64-darwin` and requiring `runewarp X.Y.Z`

A `CI` or `Nix` check run counts for step 4 only when the GitHub Actions app produced it and its details URL leads to this repository's own `push` run of `.github/workflows/ci.yml` or `.github/workflows/nix.yml` for the tagged commit on `main`, in the same check suite. A same-named check from another app, workflow, fork, event or commit is ignored, and every check run that does count must be successful. In step 5, runs from another workflow file, a fork or another commit are likewise ignored. The workflow token has `actions: read` for these run lookups.

### Image provenance

Before promoting or signing, `./scripts/release-docker-image` reads the BuildKit provenance of the index (`docker buildx imagetools inspect --format '{{json .Provenance}}'`) and, for both `linux/amd64` and `linux/arm64`, requires:

- the `RUNEWARP_BUILD_COMMIT` build argument to equal the full release commit SHA
- the builder ID to be the URL of the trusted `Images` run from step 5, with or without `/attempts/N`

SLSA v0.2 and v1 provenance predicates are both read. A missing platform, a missing predicate or any mismatch fails the release before promotion or signing. BuildKit provenance is unsigned registry metadata, so this is a consistency check; the binding between digest, run and commit comes from the run's annotation.

### Release signature identity

The expected signer is a keyless Sigstore certificate issued by `https://token.actions.githubusercontent.com` for `https://github.com/runewarp/runewarp/.github/workflows/release.yml`, run from `refs/tags/vX.Y.Z` (tag push) or `refs/heads/main` (manual publish). Every publish run, first or recovery, ends with `cosign verify` against that identity, and the job writes `signature_verified=true` only after it passes.

The GitHub Release title is the bare semantic version string (for example `0.1.0`), not a prefixed product name.

Protected release tags are enforced as a GitHub-side prerequisite through repository rules or rulesets rather than re-checked at workflow runtime.

### Rehearsal mode

For manual `rehearsal`, the workflow:

1. runs the current workflow definition and scripts from `main`
2. requires a stable `release_tag` input that matches `Cargo.toml`
3. validates release metadata and release-notes rendering
4. checks whether the crates.io version already exists through the same repo-owned probe used by the real publish path
5. skips signed-tag and protected-tag enforcement because rehearsal happens before the irreversible tag is created
6. runs `cargo publish --dry-run` against the current `main` release candidate, unless crates.io publishing is paused
7. summarizes the workflow ref, release source ref, release commit, source image lineage, exact stable Docker tags, and rendered release notes that the real release would use
8. builds, smoke tests, packages and verifies fresh native release archives from the candidate commit, uploaded as `rehearsal-archives-vX.Y.Z`, which a real publish never reuses
9. skips Docker Hub publication, Sigstore signing, archive attestation, and GitHub Release mutation

Rehearsal still writes into the trusted release Rust cache scope for the selected `release_tag`, so the later real publish for that same tag can reuse the warmed crate build state.

### Manual publish mode

For manual `publish`, the workflow:

1. runs the current workflow definition and scripts from `main`
2. checks out the selected existing `vX.Y.Z` tag as the release source tree
3. applies the same signed-tag, trusted-commit, prior-green-`CI`, prior-green-`Nix`, and successful-`Images` checks as the tag-driven publish path
4. skips an already-published crates.io version instead of publishing it again
5. validates an existing Docker Hub release tag instead of promoting again: it must point exactly at an index digest that a successful `Images` run for the commit recorded, even if a newer `Images` run has since rebuilt the commit
6. signs the release digest if a run was interrupted before signing, fails if its signature doesn't verify for the release identity, and verifies the release signature before the GitHub Release is touched
7. reuses the verified archives the tag run uploaded, re-verifies them, and fails if they are missing or expired; it never builds archives (see [Byte reuse](#byte-reuse))
8. creates no attestations; staging verifies the attestations the tag run created
9. stages the draft GitHub Release from the current workflow checkout on `main`, or, for an already published complete release, refreshes only its title and notes, so release-note fixes can be replayed for an existing tag without rebuilding artifacts from a new commit

### Native release archives

`Release` builds one archive per advertised target from `gate.release_commit`, through the shared `Release archives` workflow:

| Target | Runner | Builder |
| --- | --- | --- |
| `x86_64-unknown-linux-gnu` | `ubuntu-26.04` | digest-pinned `rust:1.95.0-bullseye` container |
| `aarch64-unknown-linux-gnu` | `ubuntu-26.04-arm` | the same multi-arch container |
| `aarch64-apple-darwin` | `macos-26` | Rust 1.95.0 through `rustup`, `MACOSX_DEPLOYMENT_TARGET=11.0` |

Each build job checks out the release commit by SHA, runs `./scripts/release-archives check-source` to assert the full SHA, the Cargo version and the `Cargo.lock` SHA-256 that the gate recorded, then runs `cargo build --locked --release --bin runewarp` with `RUNEWARP_BUILD_COMMIT` set. On Linux only the build runs inside the container; checkout, Ruby scripts and artifact actions run on the host. The bullseye builder sets the glibc 2.31 floor. Its OS is past Debian LTS, which is acceptable because it only supplies the link-time glibc; review its digest, like the `Dockerfile` digests, each release. Builds use no cache.

Then:

1. `./scripts/release-archives smoke` runs the binary on its native runner and requires the exact `--version` line (`runewarp X.Y.Z` for stable versions, plus the 12-character commit for `-dev` builds) and a usage line from `--help`. On macOS it also requires `lipo -archs` to report only `arm64`, `codesign -v` to pass (the linker's ad hoc signature; the binary is not notarized) and `vtool -show-build` to report `minos 11.0`.
2. Each binary is uploaded as `release-binary-<target>`.
3. `smoke-linux` runs `./scripts/release-archives smoke-images`, which runs `--version` and `--help` in clean `debian:11` (the glibc floor), `debian:13`, `ubuntu:26.04`, `rockylinux/rockylinux:9` and `fedora:latest` images on each Linux architecture's native runner.
4. One `Verify release archives` job on `ubuntu-26.04` runs once the builds and distro smoke tests pass. It requires exactly the three binaries, installs nFPM pinned by version and SHA-256 (`NFPM_VERSION` / `NFPM_SHA256`), packages the archives and Linux `.deb`/`.rpm` packages with `./scripts/release-archives package` using `packaging/nfpm.yaml`, checks the entire eight-file set with `./scripts/release-archives verify`, and uploads the set as one artifact.
5. `smoke-packages` runs per Linux architecture (`ubuntu-26.04` and `ubuntu-26.04-arm`) after `verify`. It downloads the verified bundle by `bundle_run_id` and `bundle_artifact_id` (`digest-mismatch: error`), so fresh runs, failed-job reruns and manual-publish reuse all test the exact same bytes. On each architecture, `./scripts/release-archives smoke-packages` installs the `.deb` on `debian:11`, `debian:13` and `ubuntu:26.04`, and the `.rpm` on `rockylinux/rockylinux:9` and `fedora:latest`, checks the exact `--version` and `--help` output, uninstalls, and confirms `/usr/bin/runewarp` and `runewarp` on `PATH` are gone.

Archive and package contract:

- Each archive is `runewarp-<version>-<target>.tar.gz` and holds one directory, `runewarp-<version>-<target>/`, with `runewarp` (mode 0755) and `LICENSE`, `README.md` and `CHANGELOG.md` (mode 0644) from the release commit.
- Packaging is deterministic: one Ruby ustar writer on one runner for `.tar.gz` archives (sorted entries, uid and gid 0, `root` user and group names, every mtime and the gzip header time set to the release commit time, and maximum compression; BSD tar is never used; each archive is built twice in memory and compared byte for byte) and pinned nFPM on that same runner for `.deb` and `.rpm` packages (timestamps from the release commit time, fixed RPM build host `runewarp-release`, normalized `root`/`root` ownership and modes; each package is built twice from independently staged inputs and compared byte for byte).
- Package file names follow format conventions: `runewarp_<v>_amd64.deb`, `runewarp_<v>_arm64.deb`, `runewarp-<v>-1.x86_64.rpm`, and `runewarp-<v>-1.aarch64.rpm`. A `-dev` version maps to `~dev`, and the RPM release number (`1`) is set for RPM only.
- Each package holds only `/usr/bin/runewarp` (0755), `README.md`, `CHANGELOG.md` (under `/usr/share/doc/runewarp/`), and the license (`/usr/share/doc/runewarp/copyright` for `.deb`, `/usr/share/licenses/runewarp/LICENSE` for `.rpm`), all mode 0644 and owned by `root`/`root`. Packages carry no services, maintainer scripts, scriptlets, triggers, users or config files.
- Package dependencies come from each Linux binary's `DT_NEEDED` entries and symbol versions: `libc6 (>= 2.31)` (`.deb`) / `glibc >= 2.31` (`.rpm`), plus `libgcc-s1` (`.deb`) / `libgcc` (`.rpm`) when `libgcc_s.so.1` is needed.
- Package headers carry maintainer/packager `Runewarp Maintainers <maintainers@runewarp.com>`, homepage `https://runewarp.com`, license `Apache-2.0`, the `Cargo.toml` description, and section `net` (configured in `packaging/nfpm.yaml`). Packages are not GPG-signed; integrity comes from the SHA-256 manifest and SLSA build provenance attestations.
- The manifest is `runewarp-<version>-sha256sums.txt` in `sha256sum` format, sorted by file name, covering all seven assets (three archives and four packages). The release file set is those seven assets plus the manifest (eight files).

`verify` requires all eight files, recomputes the manifest, reads each archive's entries, names, modes, ownership, mtimes and docs, requires a fresh packaging of the archive's own binary to give the identical tar stream, extracts it with `tar` and requires `runewarp` to be mode 0755, and runs the extracted `x86_64-unknown-linux-gnu` binary for the exact `--version` line. For both Linux binaries `readelf` must report the expected ELF machine (`Advanced Micro Devices X86-64` or `AArch64`), the glibc interpreter (`/lib64/ld-linux-x86-64.so.2` or `/lib/ld-linux-aarch64.so.1`), only glibc and `libgcc_s` `NEEDED` libraries, and no `GLIBC_*` symbol version above 2.31. For all four `.deb` and `.rpm` packages, `verify` checks every header field, dependencies derived from `DT_NEEDED`, full file list, owners, modes, doc and license bytes, the absence of maintainer scripts and triggers, and byte equality between the extracted `/usr/bin/runewarp` and the verified archive binary for that architecture.

#### Byte reuse

The verified set is uploaded once, as `release-archives-vX.Y.Z` with 90-day retention, and every later step uses those exact bytes. Before the build, the gate runs `./scripts/release-archives resolve-reuse`, which lists artifacts with that name and counts only those from this repository's own `.github/workflows/release.yml` `push` run for the tag at the release commit:

- a first tag run finds none and builds
- a rerun of the tag run, failed jobs or all jobs, finds its own earlier upload and reuses it
- a manual `publish` dispatch reuses the tag run's upload and fails if none is listed; GitHub eventually purges expired artifacts from the listing, so the message covers both a tag run that never uploaded (rerun it within GitHub's 30-day rerun window) and purged bytes (cut a new tag). A tag rerun can't outlive the 90-day retention, so it never rebuilds expired bytes
- if the matching artifact has expired, the run fails: the tested bytes are gone, so the version needs a new tag rather than a rebuild

When reusing, the build and distro smoke jobs are skipped, and `Verify release archives` downloads the artifact by run and artifact ID, failing on any digest mismatch, and verifies it again. Without a reuse decision from the gate, `Verify release archives` first runs `./scripts/release-archives current-bundle`, which reuses a set that an earlier attempt of the same run already uploaded; a failed-job rerun keeps the gate's old decision, and the name can't be uploaded twice. Rehearsal and pull request runs upload under other names, so their bytes can't be reused for a release.

Tag pushes and dispatches share one concurrency group, `release-vX.Y.Z`, so two runs for one version never overlap.

#### Archive attestation

`archive-attest` runs only for tag pushes, after the Docker job reports a verified signature. It is the only job with `attestations: write` and, beside `docker-release`, the only one with `id-token: write`. It downloads the verified set by run and artifact ID and runs `actions/attest`, pinned to a SHA, for SLSA build provenance on each archive, `.deb` package, `.rpm` package and the manifest. The provenance binds the bytes to `.github/workflows/release.yml` at `refs/tags/vX.Y.Z` and the release commit. A manual `publish` dispatch creates no attestations: a dispatch runs on `main`, so its provenance would name the wrong ref and commit.

#### Draft GitHub Release

GitHub Releases in this repository are immutable once published: assets lock at publication. `github-release` therefore only ever stages a draft. It runs after the crates.io job, the archives and package install smoke, the verified Docker signature and, for tag pushes, the attestations. It downloads the verified set, renders the notes with `--with-archives`, and runs `./scripts/stage-github-release --assets-dir`, which:

1. requires all eight assets (three archives, four packages and the manifest), and runs `gh attestation verify` on each with `--signer-workflow runewarp/runewarp/.github/workflows/release.yml`, `--source-ref refs/tags/vX.Y.Z` and `--source-digest <release commit>`, before it changes anything
2. lists releases to find an existing release for `vX.Y.Z` or a matching `untagged-*` draft, because the tag lookup never returns drafts, and fails on any listing error instead of treating it as an absent release
3. verifies that remote `refs/tags/vX.Y.Z` is a signed annotated tag object peeling to the run's release commit before creating a draft, before any `untagged-*` binding repair, and at final acceptance; a missing, lightweight, unsigned, or moved tag fails staging
4. creates an absent draft through `POST repos/<repo>/releases` with `draft: true`, `tag_name` set to `vX.Y.Z`, `target_commitish` set to the release commit, and empty notes, keeps the returned release id, and re-reads it by `GET repos/<repo>/releases/{id}` with bounded retries; if the create call's response is lost, staging lists releases with bounded retries to adopt any matching draft and fails without issuing a second create if none appears
5. uploads each missing asset by draft id, skips one whose GitHub `digest` matches the local SHA-256, and fails on a mismatch without touching it; versioned assets are never overwritten
6. deletes an empty (0-byte) `starter` asset left by a failed upload and retries by re-reading the draft by id, up to three attempts per asset; any other asset that isn't fully uploaded fails staging and is left for the maintainer
7. at final acceptance, re-reads the draft by id, requires `draft == true` and `tag_name == vX.Y.Z` (PATCHing an `untagged-*` binding to `vX.Y.Z` once after re-verifying the remote tag and re-checking by id, failing on any other binding), requires every asset to be uploaded with the matching digest, re-verifies remote tag binding immediately before mutating, and only then writes the title and notes, so the archive and package install block never sits on a draft that lacks any asset

A release that is already published gets only its title and notes refreshed when it holds every asset with the matching digest; otherwise staging fails, because the missing assets can never be added. `--notes-only` refreshes the title and notes of an existing release without assets or attestations, for releases that predate archives such as `v0.2.0`; it never creates a release.

The draft stays unpublished until the maintainer verifies all eight assets locally with `sha256sum -c` and `gh attestation verify` and publishes it, then runs `./scripts/verify-published-packages --tag vX.Y.Z` to install-test the public `.deb` and `.rpm` packages on both architectures (see [Draft release and publication](release-guide.md#draft-release-and-publication)).

Release notes list the archives, `.deb` and `.rpm` packages with install commands, the manifest and the `sha256sum` and `gh attestation verify` commands only when rendered with `--with-archives`, which only the staging job passes.

#### Archive check

`Archive check` runs on pull requests that change `.github/workflows/archives.yml`, `.github/workflows/archive-check.yml`, `.github/workflows/release.yml`, `packaging/nfpm.yaml`, `scripts/release-archives`, `scripts/stage-github-release`, `scripts/render-release-notes`, `scripts/verify-published-packages`, `scripts/lib/runewarp/release_archives.rb`, `scripts/lib/runewarp/release_assets.rb`, `scripts/lib/runewarp/release_docs.rb`, `scripts/lib/runewarp/image_lineage.rb` (the expected `--version` line), `Cargo.toml`, `Cargo.lock` or `build.rs`. It describes the pull request's merge commit with `./scripts/release-archives describe-source` and runs the full `Release archives` workflow (including package building, verification and per-architecture install smoke) for it, uploading the verified set as `pr-archives` for seven days. It has only `contents: read` and `actions: read`, uses no secrets, and attests and publishes nothing.

### crates.io publishing pause

`PUBLISHING_PAUSE_REASON` in `scripts/lib/runewarp/crates_io.rb` is the single crates.io pause switch. Publishing is currently paused because Core depends on `h3`, `h3-quinn` and `h3-webtransport` through an exact git pin to the [`runewarp/h3` fork](https://github.com/runewarp/h3), following [#253](https://github.com/runewarp/runewarp/issues/253); `cargo publish` rejects git dependencies.

While the switch holds a reason string:

- `./scripts/check-distribution package-readiness` prints a one-line `skipped:` reason instead of running `cargo publish --dry-run`, then runs `cargo metadata --format-version 1 --locked` and fails if any package has a git source other than the allowlisted `h3`, `h3-quinn`, `h3-webtransport`, and `h3-datagram` from `https://github.com/runewarp/h3`; upstream `hyperium/h3` and every other git repository are rejected, even for those crate names
- the `crate-release` job runs `./scripts/check-crates-io-publishing`, which prints the same reason and writes `paused=true`; the `Publish crate to crates.io` and `Rehearse crate publish` steps are skipped on that output
- release-notes rendering omits `cargo install --version <version> runewarp` while paused, keeping Nix, `cargo install --git`, and Docker commands
- the crates.io existence probe, release metadata, release summary, Docker promotion, and GitHub Release steps run unchanged

When the switch is `nil`, `check-crates-io-publishing` writes `paused=false`, package readiness runs only `cargo publish --dry-run`, and the release publish steps run as described above. The maintainer procedure for resuming is in [the release guide](release-guide.md#cratesio-publishing-pause).

## Workflow boundaries

The workflow keeps GitHub-specific orchestration and publish-job boundaries in YAML. Repo-owned Ruby entry points keep the rules and reusable adapters:

- `scripts/lib/runewarp/release_metadata.rb` owns stable release-tag parsing, main-image commit-tag derivation, and derived release metadata, and `scripts/resolve-release-metadata` is the GitHub Actions adapter that writes those results into the gate job environment and outputs
- `scripts/lib/runewarp/docker_hub.rb` owns Docker Hub tag URL resolution plus HTTP status lookups; `scripts/check-docker-hub-tag` prints a tag's existence, `scripts/check-distribution docker-registry-tag-absent` reuses the same lookup seam for local distribution checks, and release promotion uses it to decide whether the version tag exists
- `scripts/lib/runewarp/image_lineage.rb` owns digest-pinned image lineage: index platform digests, provenance verification, release promotion or existing-tag validation, and Sigstore signature repair and verification; `scripts/release-docker-image` is the `Release` adapter
- `scripts/lib/runewarp/release_docs.rb` owns changelog and version validation plus changelog-driven release-body rendering
- `scripts/lib/runewarp/release_gates.rb` owns rehearsal/tag gate validation
- `scripts/lib/runewarp/crates_io.rb` owns the crates.io pause switch and the git-dependency allowlist, `scripts/check-crates-io-publishing` is the workflow adapter for the pause output, and `scripts/check-distribution package-readiness` applies the allowlist while paused
- `scripts/lib/runewarp/workflow_helpers.rb` owns the GitHub API (including check-producer verification and the trusted `Images` run and digest lookup behind `scripts/resolve-images-lineage`), crates.io API, digest-pinned `Images` manifest merge, and release-summary helpers that the workflows shell out to through Ruby entry points
- `scripts/lib/runewarp/release_archives.rb` owns the archive and Linux package contract: source checks, deterministic archive and nFPM `.deb`/`.rpm` packaging, the seven-asset manifest, native, distro and package-install smoke tests, ELF checks, full set verification, byte-reuse lookup and post-publication verification; `scripts/release-archives` and `scripts/verify-published-packages` are its adapters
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

The trusted `Images` publish job and the real `Release` publish jobs run in the GitHub `release` environment. The current workflow expects:

| Secret | Purpose |
| --- | --- |
| `CARGO_REGISTRY_TOKEN` | `cargo publish` authentication for crates.io |
| `DOCKER_USERNAME` | Docker Hub login username for trusted main-image publication and stable-tag promotion |
| `DOCKER_TOKEN` | Docker Hub access token for trusted main-image publication, stable-tag promotion, and pushing Sigstore signatures |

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
- the released index is signed keylessly with Sigstore in every publish path, and the GitHub Release waits for that signature to verify
- base images stay pinned by digest in `Dockerfile`; refreshing those digests is an intentional release-prep review step
