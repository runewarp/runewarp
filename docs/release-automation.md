# Release automation

This is the canonical automation contract for CI, publication gates, trust and cache boundaries, secrets, and artifact lineage. For human release actions and recovery decisions, use [`release-guide.md`](release-guide.md); this document does not repeat that runbook.

## CI coverage

The repository now uses three top-level workflows:

- `CI` validates source changes on pull requests and `main` pushes without publishing trusted artifacts.
- `Images` runs only after a successful `CI` workflow completion for a push to `main`, publishes the trusted `main` image lineage by digest, smoke tests that published lineage on both release architectures, and records the merged index digest on its aggregate `Images` job.
- `Release` promotes one already-published trusted `main` image lineage into stable Docker tags for a signed stable tag.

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

## Release workflow

The `Release` workflow has two entry paths:

- pushing a stable `vX.Y.Z` tag for the real release gate
- `workflow_dispatch` with `mode` plus `release_tag`, where `mode=rehearsal` validates the current `main` candidate without publishing and `mode=publish` runs the current release automation against an existing stable tag

### Signed tag gate

For tag pushes and manual `publish`, the workflow:

1. validates release metadata against the selected release source tree
2. verifies that the tagged commit is already reachable from `origin/main`, so release tags cannot publish branch-only commits
3. verifies the SSH-signed tag against `.github/release-allowed-signers`
4. verifies that the tagged commit already has a successful aggregate `CI` check run from the `.github/workflows/ci.yml` push run on `main`
5. runs `./scripts/resolve-images-lineage`, which lists this repository's `.github/workflows/images.yml` `workflow_run` runs on `main` named `Images for <tagged commit>`, ignores skipped runs, requires the latest remaining run to have succeeded and recorded one `Image index digest` annotation on its `Images` job, and hands every successful run's recorded digest to the Docker job, newest first, so release cannot promote a lineage whose publish-time smoke failed or never completed. The search covers the newest 1,000 `Images` runs, the most the GitHub API lists for a filtered query
6. renders the changelog-driven release notes preview
7. checks whether crates.io publishing is paused and whether the crates.io version already exists; if either is true, the real publish step is skipped, otherwise it publishes the crate
8. runs `./scripts/release-docker-image`, which picks the newest recorded digest for a first release, or, when `X.Y.Z` already exists, the recorded digest that `X.Y.Z` points at exactly (failing if it points at any other index), then reads that index, requires exactly one `linux/amd64` and one `linux/arm64` image manifest, verifies both architectures' provenance (see [Image provenance](#image-provenance)), and probes the amd64 image by digest for the exact `--version` line the gated version prints: `runewarp X.Y.Z` for a stable release, or `runewarp X.Y.Z-dev (<12-character SHA>)` for a `-dev` build. Stable binaries print no commit, so the provenance check, not the probe, binds the image to the release commit
9. unless `X.Y.Z` already exists, checks with `docker buildx imagetools create --dry-run` that promotion would publish exactly that digest, promotes it to the public Docker tags `X.Y.Z`, `X.Y`, `X`, and `latest` without rebuilding either architecture, and fails unless `X.Y.Z` then resolves to exactly that digest
10. treats an existing `X.Y.Z` that points at an index no successful `Images` run recorded as a spent version
11. looks up the cosign signature tag `sha256-<hex>.sig` for that digest on Docker Hub; when Docker Hub confirms it is missing, signs the digest keylessly with Sigstore; when it exists, requires it to verify for the expected [release identity](#release-signature-identity); any other lookup answer fails; and finishes by verifying the expected identity
12. upserts the GitHub Release title plus notes only after the crates.io job succeeds and the Docker job reports a verified signature

A `CI` check run counts for step 4 only when the GitHub Actions app produced it and its details URL leads to this repository's own `push` run of `.github/workflows/ci.yml` for the tagged commit on `main`, in the same check suite. A same-named check from another app, workflow, fork, event or commit is ignored, and every check run that does count must be successful. In step 5, runs from another workflow file, a fork or another commit are likewise ignored. The workflow token has `actions: read` for these run lookups.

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
8. skips Docker Hub publication, Sigstore signing, and GitHub Release mutation

Rehearsal still writes into the trusted release Rust cache scope for the selected `release_tag`, so the later real publish for that same tag can reuse the warmed crate build state.

### Manual publish mode

For manual `publish`, the workflow:

1. runs the current workflow definition and scripts from `main`
2. checks out the selected existing `vX.Y.Z` tag as the release source tree
3. applies the same signed-tag, trusted-commit, prior-green-`CI`, and successful-`Images` checks as the tag-driven publish path
4. skips an already-published crates.io version instead of publishing it again
5. validates an existing Docker Hub release tag instead of promoting again: it must point exactly at an index digest that a successful `Images` run for the commit recorded, even if a newer `Images` run has since rebuilt the commit
6. signs the release digest if a run was interrupted before signing, fails if its signature doesn't verify for the release identity, and verifies the release signature before the GitHub Release is touched
7. always refreshes the GitHub Release title and notes from the current workflow checkout on `main`, so release-note fixes can be replayed for an existing tag without rebuilding artifacts from a new commit

### crates.io publishing pause

`PUBLISHING_PAUSE_REASON` in `scripts/lib/runewarp/crates_io.rb` is the single crates.io pause switch. Publishing is currently paused because Core depends on `h3`, `h3-quinn` and `h3-webtransport` through an exact git pin to the [`runewarp/h3` fork](https://github.com/runewarp/h3), following [#253](https://github.com/runewarp/runewarp/issues/253); `cargo publish` rejects git dependencies.

While the switch holds a reason string:

- `./scripts/check-distribution package-readiness` prints a one-line `skipped:` reason instead of running `cargo publish --dry-run`, then runs `cargo metadata --format-version 1 --locked` and fails if any package has a git source other than the allowlisted `h3`, `h3-quinn`, `h3-webtransport`, and `h3-datagram` from `https://github.com/runewarp/h3`; upstream `hyperium/h3` and every other git repository are rejected, even for those crate names
- the `crate-release` job runs `./scripts/check-crates-io-publishing`, which prints the same reason and writes `paused=true`; the `Publish crate to crates.io` and `Rehearse crate publish` steps are skipped on that output
- the crates.io existence probe, release metadata, release summary, release notes, Docker promotion, and GitHub Release steps run unchanged

When the switch is `nil`, `check-crates-io-publishing` writes `paused=false`, package readiness runs only `cargo publish --dry-run`, and the release publish steps run as described above. The maintainer procedure for resuming is in [the release guide](release-guide.md#cratesio-publishing-pause).

## Workflow boundaries

The workflow keeps GitHub-specific orchestration and publish-job boundaries in YAML. Repo-owned Ruby entry points keep the rules and reusable adapters:

- `scripts/lib/runewarp/release_metadata.rb` owns stable release-tag parsing, main-image commit-tag derivation, and derived release metadata, and `scripts/resolve-release-metadata` is the GitHub Actions adapter that writes those results into the gate job environment and outputs
- `scripts/lib/runewarp/docker_hub.rb` owns Docker Hub tag URL resolution plus HTTP status lookups; `scripts/check-docker-hub-tag` prints a tag's existence, `scripts/check-distribution docker-registry-tag-absent` reuses the same lookup seam for local distribution checks, and release promotion uses it to decide whether the version tag exists
- `scripts/lib/runewarp/image_lineage.rb` owns digest-pinned image lineage: index platform digests, provenance verification, release promotion or existing-tag validation, and Sigstore signature repair and verification; `scripts/release-docker-image` is the `Release` adapter
- `scripts/lib/runewarp/release_docs.rb` owns changelog and version validation plus changelog-driven release-body rendering
- `scripts/lib/runewarp/release_gates.rb` owns rehearsal/tag gate validation
- `scripts/lib/runewarp/crates_io.rb` owns the crates.io pause switch and the git-dependency allowlist, `scripts/check-crates-io-publishing` is the workflow adapter for the pause output, and `scripts/check-distribution package-readiness` applies the allowlist while paused
- `scripts/lib/runewarp/workflow_helpers.rb` owns the GitHub API (including check-producer verification and the trusted `Images` run and digest lookup behind `scripts/resolve-images-lineage`), crates.io API, digest-pinned `Images` manifest merge, release-summary, and GitHub Release upsert helpers that the workflows shell out to through Ruby entry points
- native per-architecture Docker publication and the final manifest merge still live in `Images` because runner selection, registry login, smoke ordering, and trusted artifact publication are GitHub-hosted orchestration concerns
- post-publish distribution-path probes live primarily in `Images`, while `Release` re-probes the source amd64 image's exact `--version` output by digest to confirm it carries the gated version, while provenance confirms the promoted lineage was built from the tagged commit

## Cache boundaries

The repository uses cache scope as part of the automation trust boundary:

- Rust CI caches are keyed separately for pull requests and trusted `main` pushes
- CI Docker builds use Buildx GHA cache scopes that are likewise split between pull requests and trusted `main` pushes
- the trusted `main` Images publish jobs read and refresh the same trusted-`main` Docker cache namespace that trusted `main` CI warms
- release rehearsal and release publish share only the release-scoped caches for the selected stable tag
- release jobs do not consume PR artifacts and do not rebuild Docker images

## Release environment and secrets

The trusted `Images` publish job and the real `Release` publish jobs run in the GitHub `release` environment. The current workflow expects:

| Secret | Purpose |
| --- | --- |
| `CARGO_REGISTRY_TOKEN` | `cargo publish` authentication for crates.io |
| `DOCKER_USERNAME` | Docker Hub login username for trusted main-image publication and stable-tag promotion |
| `DOCKER_TOKEN` | Docker Hub access token for trusted main-image publication, stable-tag promotion, and pushing Sigstore signatures |

For dress rehearsals, the workflow still rehearses the crate publish path unless crates.io publishing is paused, but it does not push to registries, promote Docker tags, sign images, or mutate the GitHub Release.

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
