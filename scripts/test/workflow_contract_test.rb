# frozen_string_literal: true

require_relative "support/test_helper"
require "yaml"

class WorkflowContractTest < Minitest::Test
  def ci_workflow
    @ci_workflow ||= File.read(File.join(REPO_ROOT, ".github", "workflows", "ci.yml"), encoding: "utf-8")
  end

  def images_workflow
    @images_workflow ||= File.read(File.join(REPO_ROOT, ".github", "workflows", "images.yml"), encoding: "utf-8")
  end

  def release_workflow
    @release_workflow ||= File.read(File.join(REPO_ROOT, ".github", "workflows", "release.yml"), encoding: "utf-8")
  end

  def release_jobs
    @release_jobs ||= YAML.safe_load(release_workflow).fetch("jobs")
  end

  def dockerfile
    @dockerfile ||= File.read(File.join(REPO_ROOT, "Dockerfile"), encoding: "utf-8")
  end

  def adr_files
    @adr_files ||= Dir.glob(File.join(REPO_ROOT, "docs", "adr", "*.md")).sort
  end

  def test_ci_workflow_uses_ruby_entry_points
    assert_includes(ci_workflow, "run: ./scripts/lint-workflows")
    assert_includes(ci_workflow, "run: ./scripts/validate-release-metadata ci")
    assert_includes(ci_workflow, "run: ./scripts/test-automation")
    assert_includes(ci_workflow, "./scripts/check-distribution cargo-install")
    assert_includes(ci_workflow, "run: ./scripts/check-distribution package-readiness")
    assert_includes(ci_workflow, "./scripts/check-distribution docker-image")
    assert_includes(ci_workflow, "run: ./scripts/docker-example smoke")
    assert_includes(ci_workflow, "run: ./scripts/audit-dependencies")
    refute_match(/run:\s+\S+\.sh\b/, ci_workflow)
  end

  def test_ci_requires_dependency_advisory_scan_in_rust_contract
    assert_includes(ci_workflow, "- name: Audit Rust dependencies")
    assert_includes(ci_workflow, "run: ./scripts/audit-dependencies")
    assert_includes(ci_workflow, "cargo-binstall-x86_64-unknown-linux-musl.tgz")
    assert_includes(ci_workflow, "sha256sum --check")
    assert_includes(ci_workflow, '"$HOME/.cargo/bin" >> "$GITHUB_PATH"')
    assert_match(
      /rust-contract:[\s\S]*CARGO_BINSTALL_VERSION: 1\.21\.0[\s\S]*CARGO_BINSTALL_SHA256: b1880b3631d1ff0fd1f286a0d20f82f373355651f9fbd7f4d0d7fbfe218bf562[\s\S]*Install cargo-binstall[\s\S]*Audit Rust dependencies[\s\S]*Run Rust tests/,
      ci_workflow
    )
    assert_includes(ci_workflow, "RUST_CONTRACT_RESULT: ${{ needs.rust-contract.result }}")
  end

  def test_release_workflow_uses_ruby_release_helpers
    assert_includes(release_workflow, "run: ./scripts/resolve-release-metadata")
    assert_includes(release_workflow, "run: ./scripts/validate-release-gates rehearsal")
    assert_includes(release_workflow, "run: ./scripts/validate-release-gates tag")
    assert_includes(release_workflow, "run: ./scripts/check-github-check-run")
    assert_includes(release_workflow, "run: ./scripts/render-release-notes --version \"$RELEASE_VERSION\" > /tmp/release-notes.md")
    assert_includes(release_workflow, "run: ./scripts/write-release-summary")
    assert_includes(release_workflow, "run: ./scripts/check-crates-io-publishing")
    assert_includes(release_workflow, "run: ./scripts/check-crates-io-release")
    assert_includes(release_workflow, "run: ./scripts/release-docker-image")
    assert_includes(release_workflow, "run: ./scripts/upsert-github-release")
    refute_includes(release_workflow, "python - <<'PY'")
  end

  def test_images_workflow_uses_repo_owned_entry_points
    assert_includes(images_workflow, "name: Images")
    assert_includes(images_workflow, "workflows:\n      - CI")
    assert_includes(images_workflow, "run: ./scripts/validate-release-metadata images")
    assert_includes(images_workflow, "./scripts/check-distribution docker-registry-image")
    assert_includes(images_workflow, "run: ./scripts/docker-example smoke --image-ref")
    refute_match(/run:\s+\S+\.sh\b/, images_workflow)
  end

  def test_images_workflow_only_runs_after_successful_main_ci_pushes
    assert_includes(images_workflow, "workflow_run:")
    assert_includes(images_workflow, "types:\n      - completed")
    assert_includes(images_workflow, "branches:\n      - main")
    assert_includes(images_workflow, "if: github.event.workflow_run.conclusion == 'success' && github.event.workflow_run.event == 'push'")
  end

  def test_images_workflow_scopes_docker_publish_secrets_to_release_environment
    assert_includes(images_workflow, "publish-amd64:\n    name: Publish Docker Hub amd64 image")
    assert_includes(images_workflow, "publish-arm64:\n    name: Publish Docker Hub arm64 image")
    assert_includes(images_workflow, "merge:\n    name: Merge trusted Docker Hub image lineage")
    assert_includes(images_workflow, "timeout-minutes: 60\n    environment: release")
    assert_includes(images_workflow, "timeout-minutes: 30\n    environment: release")
    assert_includes(images_workflow, "username: ${{ secrets.DOCKER_USERNAME }}")
    assert_includes(images_workflow, "password: ${{ secrets.DOCKER_TOKEN }}")
  end

  def test_images_workflow_splits_native_publish_by_architecture_before_merge
    assert_includes(images_workflow, "publish-amd64:\n    name: Publish Docker Hub amd64 image")
    assert_includes(images_workflow, "publish-arm64:\n    name: Publish Docker Hub arm64 image")
    assert_includes(images_workflow, "merge:\n    name: Merge trusted Docker Hub image lineage")
    assert_includes(images_workflow, "publish-amd64:\n    name: Publish Docker Hub amd64 image\n    if: github.event.workflow_run.conclusion == 'success' && github.event.workflow_run.event == 'push'\n    runs-on: ubuntu-26.04")
    assert_includes(images_workflow, "publish-arm64:\n    name: Publish Docker Hub arm64 image\n    if: github.event.workflow_run.conclusion == 'success' && github.event.workflow_run.event == 'push'\n    runs-on: ubuntu-26.04-arm")
    assert_includes(images_workflow, "tags: |\n            ${{ env.COMMIT_IMAGE_REF }}-amd64")
    assert_includes(images_workflow, "tags: |\n            ${{ env.COMMIT_IMAGE_REF }}-arm64")
    assert_includes(images_workflow, "smoke-amd64:\n    name: Smoke published amd64 image\n    if: github.event.workflow_run.conclusion == 'success' && github.event.workflow_run.event == 'push'\n    needs:\n      - publish-amd64")
    assert_includes(images_workflow, "smoke-arm64:\n    name: Smoke published arm64 image\n    if: github.event.workflow_run.conclusion == 'success' && github.event.workflow_run.event == 'push'\n    needs:\n      - publish-arm64")
    assert_includes(images_workflow, "merge:\n    name: Merge trusted Docker Hub image lineage\n    if: github.event.workflow_run.conclusion == 'success' && github.event.workflow_run.event == 'push'\n    needs:\n      - publish-amd64\n      - publish-arm64\n      - smoke-amd64\n      - smoke-arm64")
    assert_includes(images_workflow, "run: ./scripts/merge-docker-manifest")
  end

  def test_images_workflow_publishes_smokes_and_merges_by_digest
    %w[amd64 arm64].each do |arch|
      assert_includes(images_workflow, "    outputs:\n      digest: ${{ steps.publish.outputs.digest }}\n", "publish-#{arch} must expose its pushed digest")
      assert_includes(images_workflow, "printf 'IMAGE_REF=%s@%s\\n' \"$IMAGE_REPOSITORY\" \"$IMAGE_DIGEST\"")
      assert_includes(images_workflow, "IMAGE_DIGEST: ${{ needs.publish-#{arch}.outputs.digest }}")
    end
    assert_includes(images_workflow, "- name: Publish trusted amd64 image lineage\n        id: publish\n")
    assert_includes(images_workflow, "- name: Publish trusted arm64 image lineage\n        id: publish\n")
    assert_includes(images_workflow, "--image-ref \"$IMAGE_REF\"")
    assert_includes(images_workflow, "run: ./scripts/docker-example smoke --image-ref \"$IMAGE_REF\"")
    assert_includes(images_workflow, "    needs:\n      - publish-amd64\n      - publish-arm64\n      - smoke-amd64\n      - smoke-arm64\n")
    assert_includes(images_workflow, "AMD64_DIGEST: ${{ needs.publish-amd64.outputs.digest }}")
    assert_includes(images_workflow, "ARM64_DIGEST: ${{ needs.publish-arm64.outputs.digest }}")
    assert_includes(images_workflow, "printf 'SOURCE_IMAGE_REF<<EOF\\n%s@%s\\n%s@%s\\nEOF\\n' \"$IMAGE_REPOSITORY\" \"$AMD64_DIGEST\" \"$IMAGE_REPOSITORY\" \"$ARM64_DIGEST\"")
    refute_includes(images_workflow, "COMMIT_IMAGE_REF=%s:%s-amd64")
    refute_includes(images_workflow, "SOURCE_IMAGE_REF<<EOF\\n%s-amd64")
  end

  def test_images_workflow_records_the_trusted_run_as_provenance_builder
    assert_equal(2, images_workflow.scan("provenance: mode=max,builder-id=${{ github.server_url }}/${{ github.repository }}/actions/runs/${{ github.run_id }}").length)
    assert_equal(2, images_workflow.scan("RUNEWARP_BUILD_COMMIT=${{ github.event.workflow_run.head_sha }}").length)
  end

  def test_linux_workflows_use_ubuntu_26_04_runner_labels
    assert_includes(ci_workflow, "runs-on: ubuntu-26.04")
    refute_includes(ci_workflow, "runs-on: ubuntu-latest")
    assert_includes(images_workflow, "runs-on: ubuntu-26.04")
    assert_includes(images_workflow, "runs-on: ubuntu-26.04-arm")
    refute_includes(images_workflow, "runs-on: ubuntu-latest")
    refute_includes(images_workflow, "runs-on: ubuntu-24.04-arm")
    assert_includes(release_workflow, "runs-on: ubuntu-26.04")
    refute_includes(release_workflow, "runs-on: ubuntu-latest")
  end

  def test_ci_and_images_share_the_trusted_main_docker_cache_scope
    assert_includes(ci_workflow, "TRUSTED_MAIN_DOCKER_CACHE_FROM: type=gha,scope=main-docker")
    assert_includes(ci_workflow, "TRUSTED_MAIN_DOCKER_CACHE_TO: type=gha,scope=main-docker,mode=max")
    assert_includes(ci_workflow, "- name: Derive Docker cache flags")
    assert_includes(ci_workflow, "printf 'RUNEWARP_DOCKER_BUILD_FLAGS=--cache-from type=gha,scope=pr-%s-docker --cache-to type=gha,scope=pr-%s-docker,mode=max\\n'")
    assert_includes(ci_workflow, "printf 'RUNEWARP_DOCKER_BUILD_FLAGS=--cache-from %s --cache-to %s\\n'")
    assert_includes(ci_workflow, "\"$TRUSTED_MAIN_DOCKER_CACHE_FROM\"")
    assert_includes(ci_workflow, "\"$TRUSTED_MAIN_DOCKER_CACHE_TO\"")

    assert_includes(images_workflow, "cache-from: ${{ env.TRUSTED_MAIN_DOCKER_CACHE_FROM }}")
    assert_includes(images_workflow, "cache-to: ${{ env.TRUSTED_MAIN_DOCKER_CACHE_TO }}")
  end

  def test_ci_rust_caches_stay_split_between_pull_requests_and_trusted_main
    assert_includes(ci_workflow, "RUST_CACHE_SCOPE: ${{ github.event_name == 'pull_request' && format('pr-{0}', github.event.pull_request.number) || 'trusted-main' }}")
    assert_includes(ci_workflow, "key: ${{ runner.os }}-rust-ci-${{ env.RUST_CACHE_SCOPE }}-${{ hashFiles('Cargo.lock') }}")
    assert_includes(ci_workflow, "${{ env.RUST_DEPENDENCY_CACHE_PATHS }}")
  end

  def test_release_rust_cache_stays_in_the_separate_release_scope
    assert_includes(release_workflow, "RUST_CACHE_SCOPE: ${{ format('release-{0}', needs.gate.outputs.release_tag) }}")
    assert_includes(release_workflow, "key: ${{ runner.os }}-rust-release-${{ env.RUST_CACHE_SCOPE }}-${{ hashFiles('release-source/Cargo.lock') }}")
    assert_includes(release_workflow, "${{ env.RUST_DEPENDENCY_CACHE_PATHS }}")
    refute_includes(release_workflow, "TRUSTED_MAIN_DOCKER_CACHE_FROM")
  end

  def test_release_rehearsal_exercises_the_crates_io_release_probe
    assert_includes(release_workflow, "- name: Check whether crates.io version already exists")
    assert_includes(release_workflow, "id: crate-status")
    assert_includes(release_workflow, "RELEASE_VERSION: ${{ needs.gate.outputs.release_version }}")
    refute_includes(release_workflow, "if: github.event_name != 'workflow_dispatch' || inputs.mode == 'publish'\n        env:\n          CRATE_NAME: runewarp")
  end

  def test_release_workflow_gates_cargo_publish_on_the_crates_io_pause_switch
    assert_includes(release_workflow, "- name: Check whether crates.io publishing is paused\n        id: crate-publishing\n        run: ./scripts/check-crates-io-publishing")
    assert_includes(release_workflow, "- name: Publish crate to crates.io\n        if: (github.event_name != 'workflow_dispatch' || inputs.mode == 'publish') && steps.crate-publishing.outputs.paused != 'true' && steps.crate-status.outputs.exists != 'true'")
    assert_includes(release_workflow, "run: cargo publish --locked --manifest-path release-source/Cargo.toml")
    assert_includes(release_workflow, "- name: Rehearse crate publish\n        if: github.event_name == 'workflow_dispatch' && inputs.mode == 'rehearsal' && steps.crate-publishing.outputs.paused != 'true'")
    assert_includes(release_workflow, "run: cargo publish --dry-run --locked --manifest-path release-source/Cargo.toml")
  end

  def test_public_script_entrypoints_are_kebab_case_without_extensions
    expected_entrypoints = %w[
      audit-dependencies
      benchmark-visitor-capacity
      check-crates-io-publishing
      check-crates-io-release
      check-distribution
      check-docker-hub-tag
      check-github-check-run
      ci
      docker-example
      docker-image
      lint-workflows
      merge-docker-manifest
      release-docker-image
      render-release-notes
      resolve-images-lineage
      resolve-release-metadata
      test-automation
      upsert-github-release
      validate-release-gates
      validate-release-metadata
      write-release-summary
    ]
    scripts_dir = File.join(REPO_ROOT, "scripts")
    public_entrypoints = Dir.children(scripts_dir).select { |entry| File.file?(File.join(scripts_dir, entry)) }.sort

    assert_equal(expected_entrypoints, public_entrypoints)
    refute(public_entrypoints.any? { |entry| entry.include?("_") || entry.end_with?(".rb") })
  end

  def test_release_workflow_preserves_publish_ordering
    assert_includes(release_workflow, "steps:\n      - name: Check out the repository\n        uses: actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd # v6.0.2")
    assert_includes(release_workflow, "crate-release:\n    name: Publish crates.io release\n    needs:\n      - gate")
    assert_includes(release_workflow, "docker-release:\n    name: Promote Docker Hub release tags\n    if: github.event_name == 'push' || inputs.mode == 'publish'\n    needs:\n      - gate\n      - crate-release")
    assert_includes(release_workflow, "github-release:\n    name: Finalize GitHub release\n    if: (github.event_name == 'push' || inputs.mode == 'publish') && needs.docker-release.outputs.signature_verified == 'true'\n    needs:\n      - gate\n      - crate-release\n      - docker-release")
  end

  def test_release_workflow_promotes_prebuilt_main_images_without_rebuilding
    assert_includes(release_workflow, "run: ./scripts/release-docker-image")
    refute_includes(release_workflow, "docker/build-push-action")
    refute_includes(release_workflow, "Build amd64 release image")
    refute_includes(release_workflow, "Build arm64 release image")
  end

  def test_release_workflow_requires_successful_images_proof_for_the_release_commit
    gate = release_jobs.fetch("gate")
    images_step = gate.fetch("steps").find { |step| step["name"] == "Resolve trusted Images lineage" }

    refute_nil(images_step)
    assert_equal("images-lineage", images_step["id"])
    assert_equal("steps.release-metadata.outputs.workflow_mode == 'publish'", images_step["if"])
    assert_equal("./scripts/resolve-images-lineage", images_step["run"])
    assert_equal("${{ steps.release-source.outputs.release_commit }}", images_step.dig("env", "COMMIT_SHA"))
    assert_equal("${{ steps.images-lineage.outputs.images_lineages }}", gate.dig("outputs", "images_lineages"))
    refute_includes(release_workflow, "CHECK_NAME: Images")
  end

  def test_release_workflow_accepts_ci_proof_only_from_the_ci_push_workflow
    assert_includes(release_workflow, "- name: Verify prior green CI")
    assert_includes(release_workflow, "CHECK_NAME: CI\n          WORKFLOW_PATH: .github/workflows/ci.yml\n          WORKFLOW_EVENT: push\n        run: ./scripts/check-github-check-run")
  end

  def test_images_workflow_names_the_built_commit_and_records_the_index_digest
    assert_includes(images_workflow, "run-name: Images for ${{ github.event.workflow_run.head_sha }}\n")
    assert_includes(images_workflow, "  images:\n    name: Images\n    if: github.event.workflow_run.conclusion == 'success' && github.event.workflow_run.event == 'push'\n    needs:\n      - merge\n")
    assert_includes(images_workflow, "    outputs:\n      digest: ${{ steps.merge.outputs.digest }}\n")
    assert_includes(images_workflow, "IMAGE_DIGEST: ${{ needs.merge.outputs.digest }}")
    assert_includes(images_workflow, "printf '::notice title=Image index digest::%s\\n' \"$IMAGE_DIGEST\"")

    images_job = YAML.safe_load(images_workflow).fetch("jobs").fetch("images")
    record_step = images_job.fetch("steps").find { |step| step["run"].to_s.include?("::notice title=Image index digest::") }
    refute_nil(record_step)
    assert_nil(record_step["if"], "the digest record must be written whenever the Images job runs")
    assert_nil(images_job["continue-on-error"])
    assert_includes(images_workflow, "INDEX_IMAGE_REF: ${{ env.COMMIT_IMAGE_REF }}")
  end

  def test_release_workflow_promotes_verifies_and_signs_through_one_release_image_step
    docker_steps = release_jobs.fetch("docker-release").fetch("steps")
    release_step = docker_steps.find { |step| step["run"] == "./scripts/release-docker-image" }

    refute_nil(release_step)
    assert_equal("release-image", release_step["id"])
    assert_equal(
      {
        "REPOSITORY" => "${{ github.repository }}",
        "IMAGE_REPOSITORY" => "${{ needs.gate.outputs.image_repository }}",
        "IMAGES_LINEAGES" => "${{ needs.gate.outputs.images_lineages }}",
        "PRIMARY_IMAGE_REF" => "${{ needs.gate.outputs.primary_image_ref }}",
        "DOCKER_TAGS" => "${{ needs.gate.outputs.docker_tags }}",
        "RELEASE_COMMIT" => "${{ needs.gate.outputs.release_commit }}",
        "RELEASE_VERSION" => "${{ needs.gate.outputs.release_version }}",
        "RELEASE_TAG" => "${{ needs.gate.outputs.release_tag }}"
      },
      release_step["env"]
    )
    assert_equal(
      { "contents" => "read", "id-token" => "write" },
      release_jobs.fetch("docker-release").fetch("permissions")
    )
  end

  # Regression: a run interrupted after promotion but before signing left a version tag
  # whose existence skipped every later step, so a recovery run never signed it.
  def test_release_recovery_after_interrupted_signing_still_signs_and_verifies
    docker_steps = release_jobs.fetch("docker-release").fetch("steps")

    %w[Log\ in\ to\ Docker\ Hub Install\ cosign].each do |name|
      step = docker_steps.find { |candidate| candidate["name"] == name }
      refute_nil(step, "docker-release must run #{name}")
      assert_nil(step["if"], "#{name} must run on recovery runs too")
    end
    release_step = docker_steps.find { |step| step["run"] == "./scripts/release-docker-image" }
    refute_nil(release_step, "docker-release must run ./scripts/release-docker-image")
    assert_nil(release_step["if"], "the release image step must run on recovery runs too")
    assert_nil(release_jobs.fetch("docker-release")["continue-on-error"])
    docker_steps.each do |step|
      refute_match(/exists/, step["if"].to_s, "#{step['name']} must not be skipped because a tag already exists")
      refute_match(/cosign sign/, step["run"].to_s, "signing must go through ./scripts/release-docker-image")
    end
    assert_equal("${{ steps.release-image.outputs.signature_verified }}", release_jobs.fetch("docker-release").dig("outputs", "signature_verified"))
    assert_equal(
      "(github.event_name == 'push' || inputs.mode == 'publish') && needs.docker-release.outputs.signature_verified == 'true'",
      release_jobs.fetch("github-release").fetch("if")
    )
  end

  def test_release_gate_can_read_workflow_runs_for_check_provenance
    assert_includes(release_workflow, "permissions:\n  contents: read\n  checks: read\n  actions: read\n")
  end

  def test_dockerfile_copies_build_script_for_dev_source_builds
    assert_includes(dockerfile, "COPY Cargo.toml Cargo.lock build.rs ./")
    assert_includes(dockerfile, "COPY src ./src")
  end

  def test_adrs_use_plain_markdown_without_front_matter
    adr_files.each do |path|
      first_line = File.open(path, "r:utf-8", &:readline)

      assert_equal("#", first_line[0], "expected #{File.basename(path)} to start with a Markdown heading")
    end
  end

  def test_workflows_keep_pinned_actions_with_inline_version_comments
    { "ci.yml" => ci_workflow, "images.yml" => images_workflow, "release.yml" => release_workflow }.each do |name, workflow|
      workflow.lines.grep(/uses: /).each do |line|
        next unless line.include?("@")

        assert_includes(line, " # ", "#{name} pinned action should include an inline version comment: #{line}")
      end
    end
  end

  def test_git_hooks_are_removed_from_repo_contracts
    refute(File.exist?(File.join(REPO_ROOT, ".githooks", "pre-commit")))
    refute_includes(ci_workflow, ".githooks")
    refute_includes(images_workflow, ".githooks")
    refute_includes(release_workflow, ".githooks")
  end
end
