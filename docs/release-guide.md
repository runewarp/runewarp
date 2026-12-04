# Maintainer release guide

This is the human runbook for stable releases: prerequisites, actions, verification, and recovery. Workflow triggers, gates, trust boundaries, cache scopes, and artifact lineage are canonical in [`release-automation.md`](release-automation.md).

## Release flow

Runewarp treats a stable release as one sequence:

1. Open a **Release-prep PR** that prepares the versioned release metadata.
2. Merge that PR to `main` and wait for the aggregate `CI` check to finish green on the release commit.
3. Optionally run a **Release rehearsal** through `workflow_dispatch` to prove the candidate release metadata and gates without publishing.
4. Create and push an SSH-signed `vX.Y.Z` **Release tag** on that green `main` commit.
5. Let the `Release` workflow run the repo-owned Ruby release helpers from `main`, publish crates.io first (skipped while [crates.io publishing is paused](#cratesio-publishing-pause)), then promote the verified trusted main-image digest into the stable Docker tags and sign it, then finalize the GitHub Release.
6. If a trusted existing release tag needs a recovery rerun, use manual **Release publish** through `workflow_dispatch` with the same tag; already-published surfaces are validated or skipped instead of being mutated, and a missing image signature is repaired.
7. Move `main` forward in a follow-up change to the next minor `-dev` version and reopen `CHANGELOG.md` with `Unreleased`.

Normal release work goes through the release-prep PR. Direct pushes to `main` remain an escape hatch for repository recovery, not a second release path.

## Prerequisites

Before cutting a stable release, make sure all of these are already true:

| Requirement | What must be true |
| --- | --- |
| Signing | Your local Git setup can create an SSH-signed release tag that verifies against `.github/release-allowed-signers`. |
| Release environment | The GitHub environment is named `release`. |
| Release secrets | The `release` environment contains `CARGO_REGISTRY_TOKEN`, `DOCKER_USERNAME`, and `DOCKER_TOKEN`, and those secrets are consumed by the trusted `Images` publish job plus the `Release` publish jobs. |
| Registry ownership | The maintainer account can publish `runewarp` on crates.io and `runewarp/runewarp` on Docker Hub. |
| Tag immutability | Docker Hub tag immutability is on for version and commit tags; see [Docker Hub tag immutability](#docker-hub-tag-immutability). The workflows don't depend on it. |
| Candidate commit | The release commit is already reachable from `origin/main`. |
| CI | The aggregate `CI` check from the `CI` push run on `main` is green on the release commit before the release tag is pushed. |
| Images | The latest `Images for <release commit>` run succeeded: it published, smoke tested by digest and merged the image lineage and recorded the merged index digest. `Release` re-checks that digest's content and provenance against the tagged commit before promotion. Runs that predate digest recording can't be released; cut the release from a commit whose `Images` run recorded a digest. |

The automation revalidates signed-tag, trusted-commit, prior-CI, published-image lineage, and secret-scope requirements. It counts a `CI` check or `Images` run only when it comes from this repository's own workflow run for the release commit, so a same-named check from another app or workflow doesn't help. See [Release workflow](release-automation.md#release-workflow) and [Release environment and secrets](release-automation.md#release-environment-and-secrets) for those mechanics.

## Release-prep PR

The release-prep PR is where the release candidate becomes reviewable.

1. Update `Cargo.toml` and `Cargo.lock` to the target stable version.
2. Move curated, user-facing notes out of `Unreleased` into the versioned `CHANGELOG.md` entry, keeping "Keep a Changelog" categories and a PR reference on each retained bullet.
3. Review the release-facing docs and examples so they match the release claims.
4. Review `Dockerfile` base-image digests deliberately. Refresh them only when you intend to ship the newer base image in this release.
5. Merge the PR to `main` only after the aggregate `CI` check is green.

If the repo is already on a stable version because the post-release rollover has not happened yet, do the rollover first and then prepare the next stable release from the resulting `-dev` state.

## Release rehearsal

Use the `Release` workflow's manual form when you want a non-publishing rehearsal on the current `main` release candidate.

1. Make sure the current `main` release candidate is green.
2. Run the `Release` workflow manually with `mode` set to `rehearsal`.
3. Set `release_tag` to the stable tag you intend to cut, in `vX.Y.Z` form.
4. Confirm the workflow summary shows rehearsal mode, the workflow ref, the release source ref, the release commit, the trusted source image lineage, the exact stable Docker tags, and the rendered release notes preview.
5. Confirm the crates.io existence probe completed as part of the rehearsal run before the dry-run publish step. While crates.io publishing is paused, confirm the dry-run step was skipped and the pause check printed its reason.
6. Treat any rehearsal failure as a release-prep problem. Fix the candidate on `main`, let `CI` go green again, and rerun the rehearsal.

Rehearsal validates release metadata and gates, runs `cargo publish --dry-run`, and resolves the trusted source image lineage that real publish would promote, but it does not push Docker images, publish the crate, promote Docker tags, sign images, or create the GitHub Release.

## Real tag release

Once the candidate is green, cut the real stable release:

1. Check out the exact green `main` commit you want to publish.
2. Create an SSH-signed tag in `vX.Y.Z` form on that commit: `git tag -s vX.Y.Z <commit>`.
3. Verify the signature locally with `git tag -v vX.Y.Z`.
4. Push only that tag with `git push origin vX.Y.Z`.
5. Watch the `Release` workflow until the crates.io publish completes, the Docker tag promotion follows, and all publish jobs finish.
6. Confirm the public surfaces now agree on the released version:
   - Docker Hub has the released `X.Y.Z`, `X.Y`, `X`, and `latest` tags, and the `Promote Docker Hub release tags` log ends with `done: release signature is verified`.
   - crates.io serves the released `runewarp` version, unless crates.io publishing is paused.
   - GitHub shows the release record only after the publish jobs complete successfully.

The pushed stable tag remains the primary publish trigger. Manual dispatch also supports a real `publish` mode for rerunning the current release automation against an existing trusted tag.

## Manual publish recovery

Use manual publish when the tag already exists and you need the current release automation on `main` to finish or retry public release work for that exact version.

1. Make sure the target `vX.Y.Z` tag already exists and points at a trusted commit that is reachable from `origin/main`.
2. Run the `Release` workflow manually with `mode` set to `publish`.
3. Set `release_tag` to the existing stable tag you want to recover.
4. Watch the workflow summary to confirm it is in publish mode and targeting the expected tag.
5. Let the workflow skip an existing crates.io version, validate an existing Docker release tag, publish any missing artifact, sign the release image if it is unsigned, and refresh the GitHub Release title and notes.

Manual publish applies the same signed-tag, trusted-commit, prior-green-`CI`, successful-`Images`, and trusted-image-lineage checks as the normal tag-driven release path. The workflow definition, Ruby release helpers, and release notes come from the current `main`, while crate publication still targets the selected release tag's source tree and Docker promotion still targets the index digest that the commit's trusted `Images` run recorded, after re-verifying both architectures, its provenance and its baked-in 12-character commit SHA. An existing `X.Y.Z` Docker tag must point exactly at an index that a successful `Images` run for the commit recorded, and the GitHub Release is only touched after the release signature verifies. If a run stops with `promotion would publish another index`, no Docker tag changed: fix the automation on `main` and rerun manual publish. If the GitHub release already exists, the workflow updates its title and notes to match the current rendered changelog entry for that version.

## crates.io publishing pause

crates.io publishing is currently paused. Core depends on `h3`, `h3-quinn` and `h3-webtransport` through an exact git pin to the [`runewarp/h3` fork](https://github.com/runewarp/h3), following [#253](https://github.com/runewarp/runewarp/issues/253), and crates.io rejects git dependencies. Stable releases still publish Docker tags and the GitHub Release; the crate is not published. The mechanics are in [crates.io publishing pause](release-automation.md#cratesio-publishing-pause).

While paused, CI package readiness still fails on any git dependency other than `h3`, `h3-quinn`, `h3-webtransport`, and `h3-datagram` from `https://github.com/runewarp/h3`. Do not add other git dependencies to get around it.

To resume publishing:

1. Once published h3 crates include all fork behavior Core uses, switch every h3 dependency in `Cargo.toml` from the git pin to those crates.io versions and update `Cargo.lock`.
2. In the same PR, set `PUBLISHING_PAUSE_REASON` in `scripts/lib/runewarp/crates_io.rb` to `nil`.
3. Remove the README note about crates.io being behind, and record the resumed crates.io releases in `CHANGELOG.md`.
4. Merge only after `CI` is green; package readiness then runs `cargo publish --dry-run` again.
5. The next stable release publishes the crate. To catch crates.io up for an existing stable tag whose source has no git dependencies, use [manual publish recovery](#manual-publish-recovery); tags whose source still uses the git pin cannot be published to crates.io.

## Docker Hub tag immutability

Turn on Docker Hub tag immutability for `runewarp/runewarp` version and commit tags as defence in depth. This is a manual maintainer step in the Docker Hub repository settings; automation never changes registry settings, and the workflows check digests and content without relying on it.

1. Open the `runewarp/runewarp` repository settings on Docker Hub as a maintainer.
2. Turn on immutable tags with rules that cover the version tags (`X.Y.Z`) and the 12-character commit tags, including their `-amd64` and `-arm64` per-architecture tags.
3. Leave the floating tags mutable: `main`, `X.Y`, `X`, and `latest` move on every publish or release.
4. Check that the next `Images` run on `main` and the next release still publish their mutable tags.

## Recovery playbooks

### Rehearsal failed

If rehearsal fails, nothing public has been published yet.

1. Fix the release-prep problem on `main`.
2. Wait for `CI` to go green again.
3. Rerun the rehearsal with the same candidate tag value.

Typical causes are changelog structure mistakes, version/tag mismatch, or other release-gate failures.

### Tag gate failed before publication

If the pushed release tag fails in the gate stage before Docker Hub or crates.io publication begins, decide whether the problem is the candidate itself or only the automation around it.

1. If the release candidate metadata or trust requirements are wrong, do not move or reuse the pushed tag. Fix the cause on `main`, prepare a new patch version, wait for `CI` to go green, and cut a new SSH-signed tag for that version.
2. If the release candidate is still correct but the workflow or scripts on `main` needed a recovery fix, rerun the `Release` workflow manually in `publish` mode against the existing tag after that fix lands on `main`.

Pushed stable tags are immutable. Candidate defects consume that version even before artifact publication; automation-only defects can use manual publish against the unchanged trusted tag.

### Publication failed after a public side effect

If Docker Hub or crates.io publication has already succeeded but the workflow still fails overall, first decide whether the already-published artifact is acceptable.

1. If the already-published crate or image is correct and the missing work is only the remaining release surfaces, fix the workflow on `main` if needed and rerun manual `publish` for the same tag. The workflow skips the surfaces that already exist and completes the missing ones.
2. If any already-published public artifact is itself wrong, treat the version as spent.
3. Fix the underlying problem on `main`.
4. Prepare a new patch release with a new version.
5. Rehearse that new version if needed, then cut a new signed stable tag.

### Signing was interrupted

If the Docker tags were promoted but the run stopped before the signature verified, for example because it was cancelled or timed out during signing, the GitHub Release was not finalized.

1. Rerun manual `publish` for the same tag.
2. The run checks that the existing `X.Y.Z` tag points exactly at an index a successful `Images` run recorded, verifies that lineage, signs it once Docker Hub confirms it has no signature, verifies the signature, and then finalizes the GitHub Release.
3. If the run reports that `X.Y.Z` points at an index no successful `Images` run recorded, or that its signature doesn't verify for the release workflow identity, don't retry: treat the version as spent and cut a new patch release. A failed signature lookup is safe to retry.

The fail-forward rule still applies when a published artifact is wrong. The new manual publish path only changes the recovery story for incomplete releases whose already-published surfaces are still valid and can be left untouched.

## Post-release follow-up

After a stable release succeeds, move `main` forward explicitly:

1. Open a follow-up PR that bumps the crate to the next minor `-dev` version.
2. Reopen `CHANGELOG.md` with an `Unreleased` section at the top.
3. Keep new `Unreleased` notes limited to user-facing changes, grouped under the appropriate "Keep a Changelog" headings, with one PR reference on each bullet.
4. Merge that PR so future work lands against post-release development state instead of the already-published version.

This keeps the release history clean and makes the next release-prep PR start from the same documented pattern.
