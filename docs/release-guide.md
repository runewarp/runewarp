# Maintainer release guide

This is the human runbook for stable releases: prerequisites, actions, verification, and recovery. Workflow triggers, gates, trust boundaries, cache scopes, and artifact lineage are canonical in [`release-automation.md`](release-automation.md).

## Release flow

Runewarp treats a stable release as one sequence, with publishing the draft GitHub Release as the single release gate:

1. Open a **Release-prep PR** that prepares the versioned release metadata.
2. Merge that PR to `main` and wait for the aggregate `CI` and `Nix` checks (and `Images`) to finish green on the release commit.
3. Optionally run a **Release rehearsal** through `workflow_dispatch` (`mode=rehearsal`) to prove the candidate release metadata, planned Docker index comparison, crate dry-run, and archive pipeline without publishing.
4. Create and push an SSH-signed `vX.Y.Z` **Candidate tag** on that green `main` commit.
5. Let the `Release` workflow verify the candidate, build and install-test the native release archives and Linux `.deb`/`.rpm` packages, test the [npm candidate](release-automation.md#npm-candidate) offline, validate the candidate Homebrew formula on `macos-26`, `ubuntu-26.04`, and `ubuntu-26.04-arm`, validate the candidate AUR packages (`runewarp-bin` and `runewarp`) in `archlinux:base-devel`, run `cargo publish --dry-run` (unless [crates.io publishing is paused](#cratesio-publishing-pause)), verify and cosign-sign the candidate Docker image digest without creating any Docker tags, attest every asset of the tag's [release generation](release-automation.md#release-generations) plus `runewarp-X.Y.Z-image.txt`, stage them on a draft GitHub Release, and verify `nix run` against the tag.
6. Run the exact-candidate Managed smoke against `runewarp/runewarp@sha256:…` from the run summary or draft notes, then complete the [pre-publish checklist](#draft-release-and-publication) matching draft id, tag commit, and image digest to the recorded smoke.
7. Publish the draft GitHub Release. That triggers the `Publish` workflow (from the first tag whose commit contains `.github/workflows/publish.yml`), which re-verifies the published release, promotes the signed digest to `X.Y.Z`, `X.Y`, `X`, and `latest`, publishes the crate (unless paused), updates and verifies the Homebrew tap (`runewarp/tap/runewarp`), publishes the AUR `runewarp-bin` and `runewarp` packages, prepares, publishes (via OIDC trusted publishing from `0.4.0` onward), and verifies the npm package, and verifies the published tarballs, `.deb`/`.rpm` packages, and Docker tags automatically. Advertise a channel as available in release-facing announcements only after its live registry verification passes.
8. If any post-publish channel fails or needs recovery, use [Post-publish recovery](#post-publish-recovery) by dispatching the `Publish` workflow from `main`.
9. Move `main` forward in a follow-up change to the next minor `-dev` version and reopen `CHANGELOG.md` with `Unreleased`.

Normal release work goes through the release-prep PR. Direct pushes to `main` remain an escape hatch for repository recovery, not a second release path.

## Prerequisites

Before cutting a stable release, make sure all of these are already true:

| Requirement | What must be true |
| --- | --- |
| Signing | Your local Git setup can create an SSH-signed release tag that verifies against `.github/release-allowed-signers`. |
| Release environment | The GitHub environment is named `release`. |
| Release secrets | The `release` environment contains `CARGO_REGISTRY_TOKEN`, `DOCKER_TOKEN` (Read, Write, Delete), `TAP_APP_PRIVATE_KEY`, `AUR_SSH_PRIVATE_KEY`, and variables `DOCKER_USERNAME` and `TAP_APP_ID`. Repository Actions variables hold `AUR_ACCOUNT` (default `dtcristo`) and `NPM_EXPECTED_OWNER` (default `dtcristo`), because unprivileged dry-run and verification jobs read them outside `environment: release`. npm publication uses GitHub OIDC trusted publishing with no long-lived npm secret. Those credentials are consumed by the trusted `Images`, `Release`, `Publish`, `AUR runewarp-git`, and `Prune Docker tags` jobs. |
| Registry ownership | The maintainer account can publish `runewarp` on crates.io and `runewarp/runewarp` on Docker Hub, and npm trusted publishing is configured on the unscoped `runewarp` package for `0.4.0` onward (see [npm package](#npm-package)). |
| Tag immutability | Docker Hub tag immutability is on for `X.Y.Z` version tags only; see [Docker Hub tag immutability](#docker-hub-tag-immutability). The workflows don't depend on it. |
| Candidate commit | The release commit is already reachable from `origin/main`. |
| CI | The aggregate `CI` check from the `CI` push run on `main` is green on the release commit before the release tag is pushed. |
| Nix | The aggregate `Nix` check from the `Nix` push run on `main` is green on the release commit before the release tag is pushed. |
| Images | The latest `Images for <release commit>` run succeeded: it published, smoke tested by digest and merged the image lineage and recorded the merged index digest. `Release` re-checks that digest's content and provenance against the tagged commit before promotion. Runs that predate digest recording can't be released; cut the release from a commit whose `Images` run recorded a digest. |

The automation revalidates signed-tag, trusted-commit, prior-CI, prior-Nix, published-image lineage, and secret-scope requirements. It counts a `CI` check, `Nix` check, or `Images` run only when it comes from this repository's own workflow run for the release commit, so a same-named check from another app or workflow doesn't help. See [Release workflow](release-automation.md#release-workflow) and [Release environment and secrets](release-automation.md#release-environment-and-secrets) for those mechanics.

## Release-prep PR

The release-prep PR is where the release candidate becomes reviewable.

1. Update `Cargo.toml` and `Cargo.lock` to the target stable version.
2. Move curated, user-facing notes out of `Unreleased` into the versioned `CHANGELOG.md` entry, keeping "Keep a Changelog" categories and the PR references on each retained bullet.
3. Review the release-facing docs and examples so they match the release claims.
4. Review `Dockerfile` base-image digests, the `LINUX_BUILDER_IMAGE` and `MUSL_BUILDER_IMAGE` digests, the `ARMV7_APT_SNAPSHOT` date and `NFPM_VERSION`/`NFPM_SHA256` pin in `.github/workflows/archives.yml`, the QEMU action and `tonistiigi/binfmt` pins in `.github/workflows/archives.yml` and `.github/workflows/publish.yml`, the Raspberry Pi OS image pin in `scripts/lib/runewarp/raspios_rootfs.rb`, and `flake.lock` deliberately. Refresh them only when you intend to ship the newer base image, builder, packager, or `nixpkgs` pin in this release. The archive builder must stay on a glibc 2.31 image (`rust:<version>-bullseye`) and on the same Rust version as the `Dockerfile`, and the armv7 snapshot must serve Bullseye's `gcc-arm-linux-gnueabihf` and `libc6-dev-armhf-cross` (glibc 2.31).
5. Merge the PR to `main` only after the aggregate `CI` check is green.

If the repo is already on a stable version because the post-release rollover has not happened yet, do the rollover first and then prepare the next stable release from the resulting `-dev` state.

## Release rehearsal

Use the `Release` workflow's manual form when you want a non-publishing rehearsal on the current `main` release candidate.

1. Make sure the current `main` release candidate is green (`CI`, `Nix`, and `Images`).
2. Run the `Release` workflow manually with `mode` set to `rehearsal`.
3. Set `release_tag` to the stable tag you intend to cut, in `vX.Y.Z` form.
4. Confirm the workflow summary shows rehearsal mode, the workflow ref, the release source ref, the release commit, the candidate image digest recorded by `Images`, the planned Docker tags, and the rendered release notes preview.
5. Confirm `Rehearse Docker Hub index comparison` passed the planned-index dry-run check against the commit's recorded `Images` index.
6. Confirm the crates.io existence probe completed before the dry-run publish step. While crates.io publishing is paused, confirm the dry-run step was skipped and the pause check printed its reason.
7. Confirm the `Release archives` jobs passed: all six builds, the native smoke tests on the five targets a runner executes, the hybrid key exchange tests on both musl builds and, under QEMU, the armv7 build, the clean-distro binary runs for all five Linux targets (armv7 under QEMU in Raspberry Pi OS and Debian 11 armhf), the Tunnel smoke for both musl targets on Alpine and for armv7 under QEMU on Raspberry Pi OS, `Verify release archives`, per-architecture package install smoke (`smoke-packages`), the live systemd run of the packaged units (`smoke-systemd`), and package linting (`lint-packages`).
8. Treat any rehearsal failure as a release-prep problem. Fix the candidate on `main`, let `CI` and `Images` go green again, and rerun the rehearsal.

Rehearsal runs outside the `release` environment with no secrets. It validates release metadata and rehearsal gates, runs `cargo publish --dry-run`, looks up the `main` commit's recorded `Images` index digest for the planned-index dry-run comparison, and builds and verifies fresh archives. It does not run signed-tag or prior-CI/Nix gates, does not verify full image lineage (provenance, both platforms, or `--version` probe), and does not sign images, create Docker tags, publish the crate, attest archives, or stage a GitHub Release. A real tag run rebuilds the archives; rehearsal bytes are never released.

Pull requests that change only Rust sources don't run `Archive check`, so the static musl and armv7 targets first build when they reach `main` (see [Archive check](release-automation.md#archive-check)). Check that the latest `Archive check` run on `main` passed, and rehearse before tagging: a musl-only or armv7-only break shows up there rather than in the tag run.

## Candidate tag run

Once the candidate is green, cut the candidate tag:

1. Check out the exact green `main` commit you want to release.
2. Create an SSH-signed tag in `vX.Y.Z` form on that commit: `git tag -s vX.Y.Z <commit>`.
3. Verify the signature locally with `git tag -v vX.Y.Z`.
4. Push only that tag with `git push origin vX.Y.Z`.
5. Watch the `Release` workflow until the archives are verified, `Verify crates.io package` finishes its dry-run, `Verify and sign candidate Docker image` signs the candidate digest without creating Docker tags, `Attest release archives` attests every asset (including `runewarp-X.Y.Z-image.txt`; eleven from 0.4.0 on) and the separately tested npm tarball, `Stage GitHub release draft` stages the draft, and `Verify Nix tag` passes on all three systems.
6. Confirm nothing public has moved yet: no `X.Y.Z`, `X.Y`, `X`, or `latest` Docker tag was written for this candidate, no crate was published to crates.io, and GitHub holds a **draft** release for `vX.Y.Z` with every asset of its [release generation](release-automation.md#release-generations) plus the image record and the candidate digest (`docker pull runewarp/runewarp@sha256:…`) in both the run summary and the draft notes.

Until the draft GitHub Release is published, the tag is only a candidate; see [Replacing a bad candidate (re-tag policy)](#replacing-a-bad-candidate-re-tag-policy).

## Draft release and publication

GitHub Releases in this repository are immutable once published, and publishing the draft is the single release gate that triggers `.github/workflows/publish.yml`. Because `release: published` runs the workflow file at the tag commit, the automated publish gate applies starting from the first tag whose commit contains `.github/workflows/publish.yml`; earlier releases use [Post-publish recovery](#post-publish-recovery) from `main`.

Before publishing the draft, complete this pre-publish checklist:

1. Run the exact-candidate Managed smoke against `docker pull runewarp/runewarp@sha256:…` using the candidate digest from the `Release` run summary or draft notes, and record the smoke result.
2. Match the draft release id, the tag commit (`git rev-list -n1 vX.Y.Z`), and the candidate image digest in `runewarp-X.Y.Z-image.txt` to the recorded Managed smoke. If a staging retry changed the digest, run a new Managed smoke before publishing.
3. Download every draft asset to a clean directory: `gh release download vX.Y.Z --pattern '*' --dir /tmp/rw`.
4. Check every archive and package digest against the manifest: `(cd /tmp/rw && sha256sum -c runewarp-X.Y.Z-sha256sums.txt)`.
5. Verify build provenance on every asset (including `runewarp-X.Y.Z-image.txt`): `for f in /tmp/rw/*; do gh attestation verify "$f" --repo runewarp/runewarp; done`.
6. Publish the draft GitHub Release (`gh release edit vX.Y.Z --draft=false` or in the GitHub UI).
7. Watch the `Publish` workflow run triggered by `release: published`:
   - `Verify published release` confirms the published release id, exact asset set, every asset attestation, checksum manifest, `gh release verify`, and cosign verification of `runewarp-X.Y.Z-image.txt`.
   - `Promote Docker Hub release tags` moves `X.Y.Z` and each owned floating alias (`X.Y`, `X`, `latest`), rechecking alias ownership right before each write.
   - `Publish crate to crates.io` publishes the crate from the verified commit unless paused or already published.
   - `Publish Homebrew formula` mints a short-lived App token for `runewarp/homebrew-tap`, updates `Formula/runewarp.rb`, and triggers `Verify Homebrew tap` to install `runewarp/tap/runewarp`, assert exact `runewarp X.Y.Z`, and uninstall on `ubuntu-26.04`, `ubuntu-26.04-arm`, and `macos-26`.
   - `Publish AUR package` re-renders and re-validates `runewarp-bin` and `runewarp` in `archlinux:base-devel`, preflights package ownership against `AUR_ACCOUNT`, and pushes updates to `ssh://aur@aur.archlinux.org/<pkg>.git` (`master`).
   - `Prepare verified npm package`, `Publish npm package`, and `Verify published npm package` (for stable releases from `0.4.0` onward) rebuild and offline-smoke the attested npm tarball from the immutable GitHub Release, re-verify its digest and attestation inside the serialized `release` job, publish those exact bytes once with OIDC trusted publishing and npm provenance, verify the registry's package identity, version, `NPM_EXPECTED_OWNER`, integrity, `latest` tag, and provenance, and run clean-cache smoke tests with `npm audit signatures` on `runewarp@X.Y.Z` and bare `runewarp`.
   - `Verify published` checks all tarballs and `.deb`/`.rpm` packages against the manifest, runs native distro install smokes on `ubuntu-26.04` and `ubuntu-26.04-arm`, and confirms the Docker version tags resolve to the recorded digest.

If draft creation loses its response and no matching draft appears in GitHub's release listing during staging's bounded retries, staging stops without issuing a second create; check GitHub Releases to confirm whether the draft exists before rerunning staging so no duplicate draft is created. For a release that predates archives, such as `v0.2.0`, refresh only its notes:

```bash
./scripts/render-release-notes --version 0.2.0 > /tmp/release-notes.md
RELEASE_TAG=v0.2.0 RELEASE_VERSION=0.2.0 REPOSITORY=runewarp/runewarp RELEASE_NOTES_PATH=/tmp/release-notes.md \
  ./scripts/stage-github-release --notes-only
```

## Post-publish recovery

Once a release is published, dispatching `.github/workflows/publish.yml` (`Publish`) from `main` is the only recovery path. Use it when a post-publish channel failed, when a post-publish workflow bug needed a fix on `main`, or when backfilling a release cut before `publish.yml` existed.

1. Land any required workflow or script fix on `main` first.
2. Dispatch the `Publish` workflow from `main` with:
   - `release_tag`: the published stable tag (`vX.Y.Z`)
   - `targets`: comma-separated subset of `docker,crates,homebrew,aur,npm,verify` (`npm` requires a stable release from `0.4.0` onward; `v0.3.0` is untouched)
   - `dry_run`: leave `true` first to rehearse without touching the `release` environment or credentials
3. Confirm the dry run succeeds, then re-dispatch with `dry_run: false` for the needed targets.

`Publish` is idempotent and safe for older releases: `docker` never overwrites an existing `X.Y.Z` pointing at another digest, recovers each floating alias independently, and never moves `X.Y`, `X`, or `latest` backwards behind a newer published release. `crates` skips an already-published version. `homebrew` skips committing when `Formula/runewarp.rb` is unchanged (pushing only a verified pending publisher commit if a prior push failed in the same checkout, while workflow runs always start from a fresh clone; `--dry-run` checks local content without contacting the remote) and refuses to downgrade below the version the tap already holds. `aur` preflights AUR RPC ownership against `AUR_ACCOUNT`, skips committing when every tracked file is unchanged, bumps `pkgrel` for same-version packaging-only changes, and refuses to downgrade below the version already published on the AUR. `npm` rebuilds and offline-smokes the attested tarball from the immutable GitHub Release without workflow artifacts, re-verifies it across the job boundary, rechecks the registry inside the serialized publish job, skips publishing as an idempotent no-op when the version already exists with matching integrity, valid CI provenance, and valid `latest`, inspects the registry read-only after an ambiguous publish error without blindly retrying, refuses integrity conflicts, missing provenance, stale `latest`, or newer existing versions, and runs post-publish registry and clean-cache verification afterward (`dry_run: true` rehearses everything except the OIDC exchange, registry write, and post-publish verification). `verify-published` runs whenever `verify-release` passed, even if a sibling channel failed.

Recovery works for releases cut before the systemd units and the MIT license existed. `aur`, `aur-dry-run` and `verify-published` check out the verified release commit and take the [release contract generation](release-automation.md#release-contract-generations) from it, so an older release renders, validates and verifies without units and with its one Apache-2.0 `LICENSE`, while a newer one must carry the units and both license files. `verify-release` and `verify-published` likewise take the expected archives from the tag's [release generation](release-automation.md#release-generations), so v0.3.0 verifies against its three archives and four packages; its musl and armv7 `verify-published` legs check the manifest and skip their probes.

## Homebrew tap

Runewarp publishes `Formula/runewarp.rb` to `runewarp/homebrew-tap` (`brew install runewarp/tap/runewarp` for Apple Silicon macOS and Linux x86_64/arm64, and `brew install --HEAD runewarp/tap/runewarp` to build `main` from source, including on Intel macOS).

- **Validation**: `Release` (tag runs and rehearsals) and `Archive check` (PRs touching the archive path, `main` pushes, and weekly) validate the rendered formula against local `file://` archives with install, exact `--version`, `brew test`, `brew audit --strict`, `brew style`, and uninstall on `macos-26`, `ubuntu-26.04`, and `ubuntu-26.04-arm`, and on `macos-26` start and stop the Endpoint with `brew services` against a fixture config and identity. `Archive check` also runs `brew install --HEAD` on `macos-26` and `ubuntu-26.04` when `packaging/homebrew/runewarp.rb.erb` changes and weekly on Sunday (`23 4 * * 0` UTC).
- **Recovery**: to update or backfill only Homebrew for an already-published release, dispatch `Publish` from `main` with `release_tag=vX.Y.Z`, `targets=homebrew`, and `dry_run=true` first to inspect the rendered diff, then re-dispatch with `dry_run=false`. Releases before `0.4.0` render without the macOS `service` block, because their Endpoint subcommand is `serve`.
- **One-time manual tap bootstrap**: `scripts/publish-homebrew-tap` bootstraps an empty tap by creating `main` with `Formula/runewarp.rb` and a short `README.md`. If GitHub prevents the installation token from creating the initial `main` branch on an empty repository, initialize `runewarp/homebrew-tap` once by hand with a `README.md` commit on `main`, then rerun the `Publish` dispatch with `targets=homebrew` and `dry_run=false`.

## AUR packages

Runewarp publishes three AUR packages: two release-driven packages, `runewarp-bin` (prebuilt `x86_64` and `aarch64` release binaries) and `runewarp` (built from source at the verified signed-tag commit), plus the VCS package `runewarp-git` (static recipe in `packaging/aur/runewarp-git/` that builds `main`).

- **Validation**: `Release` (tag runs and rehearsals) and `Archive check` (PRs touching the archive path, `main` pushes, and weekly) build the `runewarp` source package in parallel with the archives and run `aur-candidate` on `ubuntu-26.04` inside digest-pinned `archlinux:base-devel` as a non-root `builder` user: rendering both release PKGBUILDs, generating `.SRCINFO` with `makepkg --printsrcinfo`, checking PKGBUILDs and built packages with `namcap`, checking `aarch64` checksum and `.SRCINFO`, building both on `x86_64`, installing `runewarp-bin`, asserting exact `--version`, swapping to `runewarp` via conflict replacement, re-checking `--version`, and uninstalling. `AUR runewarp-git` (`.github/workflows/aur-git.yml`) validates `packaging/aur/runewarp-git/` in the same Arch container on PRs and `main` pushes touching the recipe, `Cargo.toml`, `Cargo.lock`, `build.rs`, the license files, shared AUR helpers, or the workflow, plus weekly on Sunday (`37 4 * * 0` UTC) and via `workflow_dispatch`: checking `.SRCINFO` drift, running `namcap`, building from the checked-out commit, installing, verifying `--version` and doc/license files, and uninstalling.
- **`runewarp-git` push rules and one-time go-live**: `AUR runewarp-git`'s `publish` job runs only on `main` (`push`, `schedule`, or `workflow_dispatch` from `main`) in `environment: release` under the shared `publish-aur` concurrency group, passing `--skip-if-absent` so it skips cleanly before go-live and creates the package only when dispatched with `allow_create=true`. During one-time go-live (#403), create the package once by dispatching `AUR runewarp-git` from `main` with `allow_create=true`, which passes `--allow-create` instead; afterward, `AUR runewarp-git` pushes only when `packaging/aur/runewarp-git/PKGBUILD` or `.SRCINFO` changes. Whenever you edit `packaging/aur/runewarp-git/PKGBUILD`, regenerate `packaging/aur/runewarp-git/.SRCINFO` with `makepkg --printsrcinfo` in the same PR.
- **Recovery**: to update or backfill only the release AUR packages for an already-published release, dispatch `Publish` from `main` with `release_tag=vX.Y.Z`, `targets=aur`, and `dry_run=true` first to inspect the rendered PKGBUILDs and diffs without using `AUR_SSH_PRIVATE_KEY`, then re-dispatch with `dry_run=false`. Initial package creation (when a package does not yet exist on the AUR) happens only at go-live: dispatch with `allow_create=true`, which passes `--allow-create` to `./scripts/publish-aur-package` in both the dry run and the real push. Release events never set it.
- **Moving from `dtcristo` to a `runewarp` AUR account**: `AUR_ACCOUNT` (GitHub Actions repository variable, default `dtcristo`) controls both the AUR RPC ownership preflight and the `# Contributor:` comment while `# Maintainer:` stays `Runewarp Maintainers <maintainers@runewarp.com>`. When AUR account registration reopens and a dedicated `runewarp` account is created:
  1. Register the `runewarp` AUR account and attach the CI SSH public key for `AUR_SSH_PRIVATE_KEY` (or rotate to a new keypair).
  2. Transfer maintainership of `runewarp-bin`, `runewarp`, and `runewarp-git` from `dtcristo` to `runewarp` (or add `runewarp` as co-maintainer during the cutover, then transfer maintainership so the AUR RPC `Maintainer` field reports `runewarp`).
  3. Set the repository Actions variable `AUR_ACCOUNT` to `runewarp` (and update `AUR_SSH_PRIVATE_KEY` in the `release` environment if rotated), and update `# Contributor:` in `packaging/aur/runewarp-git/PKGBUILD`.
  4. Verify with a `Publish` dispatch (`targets=aur`, `dry_run=true`, then `dry_run=false`) and an `AUR runewarp-git` dispatch from `main`, then remove the CI SSH key from the `dtcristo` AUR account.

## npm package

Runewarp publishes the unscoped `runewarp` npm package automatically from `0.4.0` onward. The `0.3.0` version on npm was published manually as a bootstrap and has no CI provenance; automation leaves `0.3.0` untouched and never backfills it.

- **Trusted publishing setup**: configure [npm trusted publishing](https://docs.npmjs.com/trusted-publishers/) on the existing `runewarp` package with GitHub owner and repository `runewarp/runewarp`, workflow filename `publish.yml`, and environment `release`, and enable direct publish explicitly. Use no long-lived `NPM_TOKEN` or `NODE_AUTH_TOKEN` secret. Set repository variable `NPM_EXPECTED_OWNER` if package ownership moves from the default `dtcristo`. Configure trusted publishing shortly before cutting `0.4.0` because npm requires the first successful publish within two days of configuration. If a configuration expires before `0.4.0` ships, delete and recreate it; dry runs do not exchange OIDC tokens and cannot validate trusted publishing.
- **Supported platforms and `npx` limits**: from `0.4.0` onward, the npm package ships unchanged native binaries for Apple silicon macOS (`aarch64-apple-darwin`) and Linux x86-64 and ARM64 static musl (`x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`, which run on both glibc and Alpine) behind a small POSIX launcher with no dependencies, install scripts, or runtime downloads. ARMv7 remains available through the native GitHub Release archives. Recommend an installed binary (`npm install -g runewarp`) over `npx` for managed long-running services because the outer `npx` process may not forward every reload or termination signal.
- **Dry-run and live recovery**: to rehearse or recover only npm for a published `0.4.0` or later release, dispatch `Publish` from `main` with `release_tag=vX.Y.Z`, `targets=npm`, and `dry_run=true` first. Check the job summary for the workflow commit, verified release commit, rebuilt integrity, registry state, and safe next action. Once dry run passes, re-dispatch with `dry_run=false` to run `npm-prepare`, `npm`, and `npm-verify` without republishing sibling channels.
- **Failure recovery**: on an uncertain publish result, `Publish` checks the registry read-only before failing instead of issuing a second `npm publish`. If a run fails after an ambiguous error, inspect `runewarp` on npmjs.org before dispatching npm-only recovery. Never overwrite, unpublish, or silently bump a version. If a published version carries the wrong bytes, bad `dist-tags.latest`, or missing CI provenance, fix the issue on `main` and cut a new patch release.
- **Live release verification**: dry runs and rehearsals cannot prove that GitHub OIDC trusted publishing works on npmjs.org or that a fresh install runs cleanly from the public registry. Advertise npm as available for a release only after `Verify published npm package` passes on the live registry.

## crates.io publishing pause

crates.io publishing is currently paused. It began while Core depended on a git-pinned `h3` fork, which crates.io rejects. Core now uses only crates.io dependencies ([ADR 0017](adr/0017-web-transport-quinn-stack.md)), so resuming is a deliberate maintainer step. Stable releases still publish Docker tags and the GitHub Release; the crate is not published. The mechanics are in [crates.io publishing pause](release-automation.md#cratesio-publishing-pause).

While paused, CI package readiness still fails on any git dependency other than the legacy allowlist (`h3`, `h3-quinn`, `h3-webtransport`, and `h3-datagram` from `https://github.com/runewarp/h3`), which Core no longer uses. Do not add git dependencies.

To resume publishing:

1. Set `PUBLISHING_PAUSE_REASON` in `scripts/lib/runewarp/crates_io.rb` to `nil`, and remove the legacy git-dependency allowlist.
2. Remove the README note about crates.io being behind, and record the resumed crates.io releases in `CHANGELOG.md`.
3. Merge only after `CI` is green; package readiness then runs `cargo publish --dry-run` again.
4. The next stable release publishes the crate. To catch crates.io up for an existing published release whose source has no git dependencies, use [post-publish recovery](#post-publish-recovery) with `targets: crates`; tags whose source still uses the h3 git pin cannot be published to crates.io.

## Docker Hub tag immutability

Turn on Docker Hub tag immutability for `runewarp/runewarp` `X.Y.Z` version tags as defence in depth. This is a manual maintainer step in the Docker Hub repository settings; automation never changes registry settings, and the workflows check digests and content without relying on it.

1. Open the `runewarp/runewarp` repository settings on Docker Hub as a maintainer.
2. Turn on immutable tags with a rule that covers only `X.Y.Z` version tags.
3. Leave commit and signature tags mutable: the 12-character commit tags (and any older `-amd64` and `-arm64` per-architecture tags) and `sha256-<hex>.sig` signature tags must stay mutable so [commit-tag pruning](#docker-hub-commit-tag-pruning) can delete them after 90 days.
4. Leave the floating tags mutable: `main`, `X.Y`, `X`, and `latest` move on every publish or release.
5. Check that the next `Images` run on `main` and the next release still publish their mutable tags.

## Docker Hub commit-tag pruning

The `Prune Docker tags` workflow (`.github/workflows/prune-docker-tags.yml`) runs on every push to `main` and deletes commit tags (`^[0-9a-f]{12}(-amd64|-arm64)?$`) and cosign signature tags (`^sha256-[0-9a-f]{64}\.sig$`) older than 90 days while keeping every commit tag whose digest or platform manifest, and every signature tag whose signed digest, belongs to `:main`, a version tag, a published release, or a live draft release. It authenticates with the `release` environment's `DOCKER_USERNAME` variable and `DOCKER_TOKEN` secret, so `DOCKER_TOKEN` needs Docker Hub **Read, Write, Delete** permissions. Deletion runs only from that workflow (which grants `contents: write` so draft releases are visible); run `./scripts/prune-docker-commit-tags` without `--delete` locally to preview the `Kept commit and signature tags` and `Would prune commit and signature tags` lists.

## Recovery playbooks

### Rehearsal failed

If rehearsal fails, nothing public has been published yet.

1. Fix the release-prep problem on `main`.
2. Wait for `CI` to go green again.
3. Rerun the rehearsal with the same candidate tag value.

Typical causes are changelog structure mistakes, version/tag mismatch, or other release-gate failures.

### Replacing a bad candidate (re-tag policy)

Tags are candidates until the draft GitHub Release is published. Because the tag run publishes no Docker tags, no crate, and no public release, a version is spent only when its draft is published.

- **For transient flakes** (for example `CI`, `Nix`, or `Images` still finishing, or a transient registry/network error): rerun the tag run's failed jobs. The rerun reuses verified archives when present and signs idempotently if signing was interrupted.
- **For a bad candidate** (a defect in the tagged commit, release metadata, or automation that requires a new commit):
  1. Cancel the running `Release` workflow run and wait for all jobs to drain.
  2. Delete the draft GitHub Release if one was created.
  3. Delete the remote and local candidate tag (`git push origin :refs/tags/vX.Y.Z` and `git tag -d vX.Y.Z`).
  4. Land the fix on `main`, wait for `CI`, `Nix`, and `Images` to finish green on the new commit, and re-tag that commit with a fresh SSH-signed `vX.Y.Z` tag.

### Publication failed after the draft was published

Once the draft GitHub Release is published, the version is spent and the release assets are immutable.

1. If the published GitHub Release and candidate image are good and only a downstream channel (Docker promotion, crates.io, Homebrew, AUR, npm, or verification) failed, fix any workflow or script bug on `main` and run [Post-publish recovery](#post-publish-recovery) via `Publish` `workflow_dispatch` (dry-run first, then `dry_run: false`).
2. If any published artifact is itself wrong, fail forward: fix the defect on `main`, prepare a new patch version, and cut a new candidate tag.

## Post-release follow-up

After a stable release succeeds, move `main` forward explicitly:

1. Open a follow-up PR that bumps the crate to the next minor `-dev` version.
2. Reopen `CHANGELOG.md` with an `Unreleased` section at the top.
3. Keep new `Unreleased` notes limited to user-facing changes, grouped under the appropriate "Keep a Changelog" headings, with each bullet citing the PR or PRs that introduced it. Group closely related changes into one bullet rather than writing one bullet per PR.
4. Merge that PR so future work lands against post-release development state instead of the already-published version.

This keeps the release history clean and makes the next release-prep PR start from the same documented pattern.
