# frozen_string_literal: true

require_relative "support/test_helper"
require_relative "../lib/runewarp"
require "open3"
require "yaml"

class WorkflowContractTest < Minitest::Test
  def ci_workflow
    @ci_workflow ||= File.read(File.join(REPO_ROOT, ".github", "workflows", "ci.yml"), encoding: "utf-8")
  end

  def images_workflow
    @images_workflow ||= File.read(File.join(REPO_ROOT, ".github", "workflows", "images.yml"), encoding: "utf-8")
  end

  def images_jobs
    @images_jobs ||= YAML.safe_load(images_workflow).fetch("jobs")
  end

  def release_workflow
    @release_workflow ||= File.read(File.join(REPO_ROOT, ".github", "workflows", "release.yml"), encoding: "utf-8")
  end

  def release_jobs
    @release_jobs ||= YAML.safe_load(release_workflow).fetch("jobs")
  end

  def publish_workflow
    @publish_workflow ||= File.read(File.join(REPO_ROOT, ".github", "workflows", "publish.yml"), encoding: "utf-8")
  end

  def publish_jobs
    @publish_jobs ||= YAML.safe_load(publish_workflow).fetch("jobs")
  end

  def archives_workflow
    @archives_workflow ||= File.read(File.join(REPO_ROOT, ".github", "workflows", "archives.yml"), encoding: "utf-8")
  end

  def archives_jobs
    @archives_jobs ||= YAML.safe_load(archives_workflow).fetch("jobs")
  end

  def archive_check_workflow
    @archive_check_workflow ||= File.read(File.join(REPO_ROOT, ".github", "workflows", "archive-check.yml"), encoding: "utf-8")
  end

  def nix_workflow
    @nix_workflow ||= File.read(File.join(REPO_ROOT, ".github", "workflows", "nix.yml"), encoding: "utf-8")
  end

  def nix_jobs
    @nix_jobs ||= YAML.safe_load(nix_workflow).fetch("jobs")
  end

  def prune_docker_tags_workflow
    @prune_docker_tags_workflow ||= File.read(File.join(REPO_ROOT, ".github", "workflows", "prune-docker-tags.yml"), encoding: "utf-8")
  end

  def aur_git_workflow
    @aur_git_workflow ||= File.read(File.join(REPO_ROOT, ".github", "workflows", "aur-git.yml"), encoding: "utf-8")
  end

  def aur_git_jobs
    @aur_git_jobs ||= YAML.safe_load(aur_git_workflow).fetch("jobs")
  end

  def prune_docker_tags_jobs
    @prune_docker_tags_jobs ||= YAML.safe_load(prune_docker_tags_workflow).fetch("jobs")
  end

  STAGE_RELEASE_IF = "${{ !cancelled() && github.event_name == 'push' && needs.crate-release.result == 'success' && needs.archives.result == 'success' && needs.homebrew-candidate.result == 'success' && needs.aur-candidate.result == 'success' && needs.docker-candidate.outputs.signature_verified == 'true' && needs.archive-attest.result == 'success' }}"
  TAP_TOKEN_ACTION = "actions/create-github-app-token@f418cff399f7aef4c2f0ad47e25ca7a6abbdd6fc"
  LINUX_BUILDER_IMAGE = "rust:1.95.0-bullseye@sha256:28afaeb8445f2a2e7d878bd34ed39ba02bb517efb29986188cbd59b7cf4f2fdf"
  MUSL_BUILDER_IMAGE = "rust:1.95.0-alpine@sha256:606fd313a0f49743ee2a7bd49a0914bab7deedb12791f3a846a34a4711db7ed2"
  LINUX_LEGS = [
    { "target" => "x86_64-unknown-linux-gnu", "runner" => "ubuntu-26.04" },
    { "target" => "aarch64-unknown-linux-gnu", "runner" => "ubuntu-26.04-arm" },
    { "target" => "x86_64-unknown-linux-musl", "runner" => "ubuntu-26.04" },
    { "target" => "aarch64-unknown-linux-musl", "runner" => "ubuntu-26.04-arm" },
    { "target" => "armv7-unknown-linux-gnueabihf", "runner" => "ubuntu-26.04" }
  ].freeze
  ARMV7 = "armv7-unknown-linux-gnueabihf"
  ARMV7_APT_SNAPSHOT = "20260518T000000Z"
  SETUP_QEMU_ACTION = "docker/setup-qemu-action@99012661954931238ded8c8b007157a8430204e1"
  BINFMT_IMAGE = "docker.io/tonistiigi/binfmt:qemu-v10.2.3@sha256:400a4873b838d1b89194d982c45e5fb3cda4593fbfd7e08a02e76b03b21166f0"
  ARCH_CONTAINER_IMAGE = "archlinux:base-devel@sha256:25f10772416c8021a1a6bbdc2598c76b71645cc405335b52c02d13bdf37059a3"

  def steps_named(job)
    job.fetch("steps").to_h { |step| [step["name"], step] }
  end

  def test_archive_builds_run_on_native_runners_for_every_target_of_the_current_generation
    build = archives_jobs.fetch("build")
    matrix = build.dig("strategy", "matrix", "include")

    legs = LINUX_LEGS.map { |leg| leg["target"] == ARMV7 ? leg.merge("binary" => "target/#{ARMV7}/release/runewarp") : leg }
    assert_equal(legs + [{ "target" => "aarch64-apple-darwin", "runner" => "macos-26" }], matrix)
    assert_equal(Runewarp::ReleaseArchives::GENERATIONS.last.fetch(:targets).sort, matrix.map { |leg| leg["target"] }.sort, "the build matrix ships the newest release generation")
    assert_equal("${{ matrix.runner }}", build["runs-on"])
    assert_equal("inputs.reuse_artifact_id == ''", build["if"])
    assert_equal({ "contents" => "read" }, build["permissions"])
  end

  def test_archive_builds_check_the_gated_source_before_a_locked_release_build
    steps = archives_jobs.fetch("build").fetch("steps")
    names = steps.map { |step| step["name"] }
    source = steps_named(archives_jobs.fetch("build")).fetch("Check out release source")

    assert_equal("${{ inputs.release_commit }}", source.dig("with", "ref"))
    assert_operator(names.index("Check release source"), :<, names.index("Build Linux binary in the glibc 2.31 builder"))
    assert_operator(names.index("Check release source"), :<, names.index("Build macOS binary"))
    assert_operator(names.index("Check release source"), :<, names.index("Build static musl binary in the Alpine builder"))
    assert_includes(archives_workflow, "./scripts/release-archives check-source --repo-root \"$PWD/release-source\" --commit \"$RELEASE_COMMIT\" --version \"$RELEASE_VERSION\" --cargo-lock-sha256 \"$CARGO_LOCK_SHA256\"")
    assert_equal(3, archives_workflow.scan("build --locked --release --bin runewarp").length)
    assert_includes(archives_workflow, "RUST_TOOLCHAIN: 1.95.0")
    assert_includes(archives_workflow, "LINUX_BUILDER_IMAGE: #{LINUX_BUILDER_IMAGE}")
    assert_includes(archives_workflow, "MUSL_BUILDER_IMAGE: #{MUSL_BUILDER_IMAGE}")
    assert_includes(archives_workflow, "MACOSX_DEPLOYMENT_TARGET: \"11.0\"")
    assert_equal(2, archives_workflow.scan("./scripts/release-archives check-source").length, "build and verify both check the source")
  end

  def test_linux_binaries_build_in_the_container_while_packaging_stays_on_the_host
    linux = steps_named(archives_jobs.fetch("build")).fetch("Build Linux binary in the glibc 2.31 builder")
    musl = steps_named(archives_jobs.fetch("build")).fetch("Build static musl binary in the Alpine builder")

    assert_equal("endsWith(matrix.target, '-linux-gnu')", linux["if"])
    assert_includes(linux["run"], "docker run --rm")
    assert_includes(linux["run"], "\"$LINUX_BUILDER_IMAGE\"")
    assert_equal("endsWith(matrix.target, '-linux-musl')", musl["if"])
    assert_includes(musl["run"], "docker run --rm")
    assert_includes(musl["run"], "\"$MUSL_BUILDER_IMAGE\"")
    assert_includes(musl["run"], "apk info -e gcc musl-dev")
    assert_includes(musl["run"], "cargo build --locked --release --bin runewarp")
    refute(archives_jobs.values.any? { |job| job.key?("container") }, "checkout, packaging and artifacts run on the host")
    assert_includes(archives_workflow, "./scripts/release-archives smoke --target \"$TARGET\"")
  end

  # armv7 cross-builds in the same Debian 11 container as the glibc targets, so it links
  # against glibc 2.31, with Debian's armhf cross compiler and glibc from a fixed
  # snapshot.debian.org date. It uploads the cross build's own output path.
  def test_armv7_cross_builds_in_the_glibc_builder_with_debian_toolchain_from_a_pinned_snapshot
    build = archives_jobs.fetch("build")
    steps = steps_named(build)
    names = build.fetch("steps").map { |step| step["name"] }
    armv7 = steps.fetch("Build armv7 binary in the glibc 2.31 builder with Debian's armhf cross toolchain")

    assert_includes(archives_workflow, "ARMV7_APT_SNAPSHOT: #{ARMV7_APT_SNAPSHOT}")
    assert_equal("matrix.target == '#{ARMV7}'", armv7["if"])
    assert_operator(names.index("Check release source"), :<, names.index(armv7["name"]))
    run = armv7["run"]
    assert_includes(run, "\"$LINUX_BUILDER_IMAGE\"")
    assert_includes(run, "http://snapshot.debian.org/archive/%s/%s %s main")
    assert_includes(run, "\"$ARMV7_APT_SNAPSHOT\"")
    assert_includes(run, "debian bullseye")
    assert_includes(run, "debian-security bullseye-security")
    assert_includes(run, "rm -f /etc/apt/sources.list.d/*")
    assert_includes(run, "apt-get install -y -qq --no-install-recommends gcc-arm-linux-gnueabihf libc6-dev-armhf-cross qemu-user")
    assert_includes(run, "-e CARGO_TARGET_ARMV7_UNKNOWN_LINUX_GNUEABIHF_LINKER=arm-linux-gnueabihf-gcc")
    assert_includes(run, "-e CC_armv7_unknown_linux_gnueabihf=arm-linux-gnueabihf-gcc")
    assert_includes(run, "-e AR_armv7_unknown_linux_gnueabihf=arm-linux-gnueabihf-ar")
    assert_includes(run, "cargo build --locked --release --target #{ARMV7} --bin runewarp")
    assert_equal("release-source/${{ matrix.binary || 'target/release/runewarp' }}", build.dig("env", "BINARY"))
    assert_equal("${{ env.BINARY }}", steps.fetch("Upload the built binary").dig("with", "path"))
    native = steps.fetch("Smoke test the binary on its native runner")
    assert_equal("matrix.target != '#{ARMV7}'", native["if"])
    assert_includes(native["run"], "--binary \"$PWD/$BINARY\"")
  end

  # The same tests run against the armv7 build under qemu-user as a Pi 2's Cortex-A7, after the
  # upload, in the builder that cross-compiled the binary.
  def test_armv7_builds_run_the_hybrid_key_exchange_tests_under_qemu
    build = archives_jobs.fetch("build")
    names = build.fetch("steps").map { |step| step["name"] }
    tests = steps_named(build).fetch("Test hybrid key exchange on the armv7 build under QEMU")
    armv7 = steps_named(build).fetch("Build armv7 binary in the glibc 2.31 builder with Debian's armhf cross toolchain")

    assert_equal("matrix.target == '#{ARMV7}'", tests["if"])
    assert_includes(armv7["run"], "-e CARGO_TARGET_ARMV7_UNKNOWN_LINUX_GNUEABIHF_RUNNER=\"qemu-arm -cpu cortex-a7 -L /usr/arm-linux-gnueabihf\"")
    assert_includes(tests["run"], "docker exec armv7-builder cargo test --locked --release --target #{ARMV7} --test controlled_link_key_exchange --test managed_session_downlink")
    assert_operator(names.index("Upload the built binary"), :<, names.index(tests["name"]))
  end

  # Each Linux build leg smokes its own uploaded bytes as soon as they exist, so no target
  # waits on the slowest build, and before the hybrid tests, whose test build may relink them.
  def test_linux_binaries_run_in_clean_distro_images_in_their_own_build_leg
    build = archives_jobs.fetch("build")
    steps = steps_named(build)
    names = build.fetch("steps").map { |step| step["name"] }

    refute(archives_jobs.key?("smoke-linux"), "smokes run inside each build leg, not behind the whole matrix")
    images = steps.fetch("Run the binary in clean distro images")
    assert_equal("runner.os == 'Linux'", images["if"])
    assert_includes(images["run"], "./scripts/release-archives smoke-images --target \"$TARGET\" --binary \"$PWD/$BINARY\" --version \"$RELEASE_VERSION\" --commit \"$RELEASE_COMMIT\"")
    qemu = steps.fetch("Set up QEMU for armv7")
    assert_equal("matrix.target == '#{ARMV7}'", qemu["if"])
    assert_equal(SETUP_QEMU_ACTION, qemu["uses"])
    assert_equal({ "image" => BINFMT_IMAGE, "platforms" => "arm", "cache-image" => false }, qemu["with"])
    tunnel = steps.fetch("Run a Tunnel with the binary")
    assert_equal("endsWith(matrix.target, '-linux-musl') || matrix.target == '#{ARMV7}'", tunnel["if"])
    assert_includes(tunnel["run"], "./scripts/release-archives smoke-tunnel --target \"$TARGET\" --binary \"$PWD/$BINARY\"")

    assert_operator(names.index("Upload the built binary"), :<, names.index("Set up QEMU for armv7"))
    assert_operator(names.index("Set up QEMU for armv7"), :<, names.index("Run the binary in clean distro images"))
    assert_operator(names.index("Run the binary in clean distro images"), :<, names.index("Run a Tunnel with the binary"))
    assert_operator(names.index("Run a Tunnel with the binary"), :<, names.index("Test hybrid key exchange on the musl build"))
    assert_operator(names.index("Run a Tunnel with the binary"), :<, names.index("Test hybrid key exchange on the armv7 build under QEMU"))
  end

  # The shared workflow checks out its automation at the commit under test, never a mutable ref.
  def test_archive_automation_checkouts_pin_to_the_event_commit
    refs = archives_jobs.flat_map do |_id, job|
      Array(job["steps"]).select { |step| step["name"] == "Check out the repository" }.map { |step| step.dig("with", "ref") }
    end

    refute_empty(refs)
    refs.each { |ref| assert_equal("${{ github.event_name == 'workflow_dispatch' && 'refs/heads/main' || github.sha }}", ref) }
    refute_includes(archives_workflow, "github.ref }}")
  end

  # The hybrid key exchange tests run against the musl build of the release source, after the
  # binary is uploaded, so the test build can never replace the shipped bytes.
  def test_musl_builds_run_the_hybrid_key_exchange_tests_in_the_alpine_builder
    build = archives_jobs.fetch("build")
    names = build.fetch("steps").map { |step| step["name"] }
    tests = steps_named(build).fetch("Test hybrid key exchange on the musl build")

    assert_equal("endsWith(matrix.target, '-linux-musl')", tests["if"])
    assert_includes(tests["run"], "\"$MUSL_BUILDER_IMAGE\"")
    assert_includes(tests["run"], "cargo test --locked --release --test controlled_link_key_exchange --test managed_session_downlink")
    assert_operator(names.index("Upload the built binary"), :<, names.index("Test hybrid key exchange on the musl build"))
  end

  def test_one_verify_job_packages_or_reuses_and_verifies_the_whole_set
    verify = archives_jobs.fetch("verify")
    steps = steps_named(verify)

    assert_equal(%w[build], verify["needs"])
    assert_equal("${{ !cancelled() && !failure() }}", verify["if"])
    assert_equal("ubuntu-26.04", verify["runs-on"])
    assert_equal({ "contents" => "read", "actions" => "read" }, verify["permissions"])
    assert_equal("./scripts/release-archives current-bundle", steps.fetch("Resolve archives to verify")["run"])
    assert_equal("${{ inputs.reuse_artifact_id }}", steps.fetch("Resolve archives to verify").dig("env", "REUSE_ARTIFACT_ID"))
    assert_equal("steps.bytes.outputs.artifact_id == ''", steps.fetch("Install pinned nFPM")["if"])
    assert_includes(archives_workflow, "NFPM_VERSION: 2.49.0")
    assert_includes(archives_workflow, "NFPM_SHA256: 2afaa5ffb5e3493402e31e7c67a5a1fb42133e3f66fc315ca0051934125561c7")
    assert_includes(steps.fetch("Install pinned nFPM")["run"], "sha256sum --check")
    assert_equal("steps.bytes.outputs.artifact_id == ''", steps.fetch("Package release archives")["if"])
    assert_equal("steps.bytes.outputs.artifact_id != ''", steps.fetch("Download reused release archives")["if"])
    assert_equal("${{ steps.bytes.outputs.run_id }}", steps.fetch("Download reused release archives").dig("with", "run-id"))
    assert_equal("${{ steps.bytes.outputs.artifact_id }}", steps.fetch("Download reused release archives").dig("with", "artifact-ids"))
    assert_equal("error", steps.fetch("Download reused release archives").dig("with", "digest-mismatch"))
    assert_nil(steps.fetch("Verify release archives")["if"])
    assert_includes(steps.fetch("Verify release archives")["run"], "--run-target x86_64-unknown-linux-gnu")
    upload = steps.fetch("Upload verified release archives")
    assert_equal("steps.bytes.outputs.artifact_id == ''", upload["if"])
    assert_equal("${{ inputs.bundle_name }}", upload.dig("with", "name"))
    assert_equal("${{ inputs.retention_days }}", upload.dig("with", "retention-days"))
    assert_equal(false, upload.dig("with", "overwrite"))
  end

  def test_package_install_smoke_runs_per_architecture_after_verify_using_bundle_ids
    smoke = archives_jobs.fetch("smoke-packages")
    steps = steps_named(smoke)

    assert_equal(["verify"], smoke["needs"])
    assert_equal({ "contents" => "read", "actions" => "read" }, smoke["permissions"])
    assert_equal(
      [
        { "target" => "x86_64-unknown-linux-gnu", "runner" => "ubuntu-26.04" },
        { "target" => "aarch64-unknown-linux-gnu", "runner" => "ubuntu-26.04-arm" }
      ],
      smoke.dig("strategy", "matrix", "include")
    )
    download = steps.fetch("Download verified release bundle")
    assert_equal("${{ needs.verify.outputs.bundle_run_id }}", download.dig("with", "run-id"))
    assert_equal("${{ needs.verify.outputs.bundle_artifact_id }}", download.dig("with", "artifact-ids"))
    assert_equal("error", download.dig("with", "digest-mismatch"))
    assert_equal("${{ inputs.release_commit }}", steps.fetch("Check out release source").dig("with", "ref"))
    assert_includes(steps.fetch("Install-test packages on clean distros")["run"], "./scripts/release-archives smoke-packages --dir \"$PWD/dist\" --repo-root \"$PWD/release-source\" --target \"$TARGET\" --version \"$RELEASE_VERSION\" --commit \"$RELEASE_COMMIT\"")
  end

  # The live systemd test and the package linters gate the bundle in every caller, release
  # included, because a failed job fails the reusable workflow.
  def test_systemd_units_run_live_on_both_architectures_and_packages_are_linted
    live = archives_jobs.fetch("smoke-systemd")
    steps = steps_named(live)

    assert_equal(["verify"], live["needs"])
    assert_equal({ "contents" => "read", "actions" => "read" }, live["permissions"])
    assert_equal(
      [
        { "target" => "x86_64-unknown-linux-gnu", "runner" => "ubuntu-26.04" },
        { "target" => "aarch64-unknown-linux-gnu", "runner" => "ubuntu-26.04-arm" }
      ],
      live.dig("strategy", "matrix", "include")
    )
    assert_operator(live["timeout-minutes"], :<=, 30)
    assert_equal("${{ inputs.release_commit }}", steps.fetch("Check out release source").dig("with", "ref"))
    assert_equal("${{ needs.verify.outputs.bundle_artifact_id }}", steps.fetch("Download verified release bundle").dig("with", "artifact-ids"))
    assert_includes(steps.fetch("Run the packaged units under systemd")["run"], "./scripts/release-archives smoke-systemd --dir \"$PWD/dist\" --repo-root \"$PWD/release-source\" --target \"$TARGET\" --version \"$RELEASE_VERSION\"")

    lint = archives_jobs.fetch("lint-packages")
    lint_steps = steps_named(lint)
    assert_equal(["verify"], lint["needs"])
    assert_includes(lint_steps.fetch("Install package linters")["run"], "lintian rpmlint rpm")
    assert_includes(lint_steps.fetch("Lint Linux packages")["run"], "./scripts/release-archives lint-packages --dir \"$PWD/dist\" --version \"$RELEASE_VERSION\"")
  end

  def test_release_builds_archives_from_the_gated_commit_through_the_shared_workflow
    archives = release_jobs.fetch("archives")

    assert_equal("./.github/workflows/archives.yml", archives["uses"])
    assert_equal(
      {
        "release_commit" => "${{ needs.gate.outputs.release_commit }}",
        "release_version" => "${{ needs.gate.outputs.release_version }}",
        "cargo_lock_sha256" => "${{ needs.gate.outputs.cargo_lock_sha256 }}",
        "bundle_name" => "${{ needs.gate.outputs.archive_bundle_name }}",
        "retention_days" => 90,
        "reuse_run_id" => "${{ needs.gate.outputs.archive_reuse_run_id }}",
        "reuse_artifact_id" => "${{ needs.gate.outputs.archive_reuse_artifact_id }}"
      },
      archives["with"]
    )
    assert_equal({ "contents" => "read", "actions" => "read" }, archives["permissions"])
    refute(archives.key?("secrets"))
    gate_steps = steps_named(release_jobs.fetch("gate"))
    assert_equal("./scripts/release-archives resolve-reuse", gate_steps.fetch("Resolve release archive bytes")["run"])
    assert_equal("./scripts/release-archives describe-source --repo-root \"$PWD/release-source\"", gate_steps.fetch("Describe release archive source")["run"])
  end

  def test_release_attests_archives_in_the_only_job_that_can_write_attestations
    attest = release_jobs.fetch("archive-attest")

    assert_equal("github.event_name == 'push' && needs.docker-candidate.outputs.signature_verified == 'true'", attest["if"])
    assert_equal({ "contents" => "read", "actions" => "read", "id-token" => "write", "attestations" => "write" }, attest["permissions"])
    assert_includes(release_workflow, "uses: actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6 # v4.2.2")
    assert_includes(release_workflow, "subject-path: |\n            dist/runewarp-*.tar.gz\n            dist/runewarp_*.deb\n            dist/runewarp-*.rpm\n            dist/runewarp-*-sha256sums.txt\n            dist/runewarp-*-image.txt")

    attesting = release_jobs.select { |_name, job| job.dig("permissions", "attestations") == "write" }.keys
    assert_equal(["archive-attest"], attesting)
    id_token = release_jobs.select { |_name, job| job.dig("permissions", "id-token") == "write" }.keys
    assert_equal(%w[docker-candidate archive-attest], id_token)
    refute_includes(archives_workflow, "id-token")
    refute_includes(archives_workflow, "attestations:")
  end

  def test_release_stages_a_draft_after_the_docker_signature_and_attestations
    stage = release_jobs.fetch("github-release")
    steps = steps_named(stage)

    assert_equal(STAGE_RELEASE_IF, stage["if"])
    assert_equal({ "contents" => "write", "actions" => "read", "attestations" => "read" }, stage["permissions"])
    assert_equal("${{ needs.archives.outputs.bundle_artifact_id }}", steps.fetch("Download verified release archives").dig("with", "artifact-ids"))
    assert_equal("${{ needs.archives.outputs.bundle_run_id }}", steps.fetch("Download verified release archives").dig("with", "run-id"))
    assert_equal("${{ needs.gate.outputs.release_commit }}", steps.fetch("Stage draft GitHub release").dig("env", "RELEASE_COMMIT"))
    assert_includes(steps.fetch("Render release notes")["run"], '--image-digest "$IMAGE_DIGEST"')
    refute_includes(release_workflow, "--latest")
  end

  def test_release_tag_push_checkouts_pin_to_the_event_commit
    checkouts = release_jobs.flat_map do |job_id, job|
      Array(job["steps"])
        .select { |step| step["uses"].to_s.start_with?("actions/checkout@") }
        .map { |step| ["#{job_id}/#{step['name']}", step.dig("with", "ref")] }
    end

    expected = [
      ["gate/Check out the repository", "${{ github.event_name == 'workflow_dispatch' && 'refs/heads/main' || github.sha }}"],
      ["gate/Check out release source", "${{ github.event_name == 'workflow_dispatch' && steps.release-metadata.outputs.release_source_ref || github.sha }}"],
      ["crate-release/Check out the repository", "${{ github.event_name == 'workflow_dispatch' && 'refs/heads/main' || github.sha }}"],
      ["crate-release/Check out release source", "${{ github.event_name == 'workflow_dispatch' && needs.gate.outputs.release_source_ref || github.sha }}"],
      ["docker-rehearsal/Check out the repository", "refs/heads/main"],
      ["homebrew-candidate/Check out the repository", "${{ github.event_name == 'workflow_dispatch' && 'refs/heads/main' || github.sha }}"],
      ["aur-source-package/Check out the repository", "${{ github.event_name == 'workflow_dispatch' && 'refs/heads/main' || github.sha }}"],
      ["aur-source-package/Check out release source", "${{ github.event_name == 'workflow_dispatch' && needs.gate.outputs.release_source_ref || github.sha }}"],
      ["aur-candidate/Check out the repository", "${{ github.event_name == 'workflow_dispatch' && 'refs/heads/main' || github.sha }}"],
      ["aur-candidate/Check out release source", "${{ github.event_name == 'workflow_dispatch' && needs.gate.outputs.release_source_ref || github.sha }}"],
      ["docker-candidate/Check out the repository", "${{ github.sha }}"],
      ["github-release/Check out the repository", "${{ github.sha }}"]
    ]

    assert_equal(expected, checkouts)
    checkouts.each do |name, ref|
      refute_includes(ref.to_s, "github.ref", "#{name} must not check out the mutable tag ref")
    end
  end

  def test_release_tag_push_and_dispatch_share_one_concurrency_key
    concurrency = YAML.safe_load(release_workflow).fetch("concurrency")

    assert_equal("release-${{ github.event_name == 'workflow_dispatch' && inputs.release_tag || github.ref_name }}", concurrency["group"])
    assert_equal(false, concurrency["cancel-in-progress"])
  end

  def test_pull_requests_rehearse_the_archive_path_read_only
    workflow = YAML.safe_load(archive_check_workflow)
    paths = workflow.fetch(true).dig("pull_request", "paths") # YAML reads the bare `on` key as true

    %w[.github/workflows/archives.yml .github/workflows/archive-check.yml packaging/nfpm.yaml packaging/systemd/** scripts/lib/runewarp.rb scripts/lib/runewarp/release_contract.rb scripts/lib/runewarp/systemd_smoke.rb scripts/lib/runewarp/tunnel_smoke.rb scripts/lib/runewarp/raspios_rootfs.rb scripts/lib/runewarp/package_lint.rb scripts/release-archives scripts/lib/runewarp/release_archives.rb Cargo.toml Cargo.lock build.rs].each do |path|
      assert_includes(paths, path)
    end
    # Release-only and publish-only automation, and image_lineage.rb, whose expected --version line
    # its own unit tests cover in CI: the main push after merge and the release rehearsal cover them.
    %w[.github/workflows/release.yml .github/workflows/publish.yml scripts/stage-github-release scripts/render-release-notes scripts/publish-homebrew-tap scripts/publish-aur-package scripts/verify-published-packages scripts/lib/runewarp/publish_release.rb scripts/lib/runewarp/release_assets.rb scripts/lib/runewarp/release_docs.rb scripts/lib/runewarp/image_lineage.rb].each do |path|
      refute_includes(paths, path)
    end
    assert_equal({ "contents" => "read", "actions" => "read" }, workflow["permissions"])
    refute_includes(archive_check_workflow, "secrets.")
    refute_includes(archive_check_workflow, "pull_request_target")
    job = workflow.fetch("jobs").fetch("archives")
    assert_equal("./.github/workflows/archives.yml", job["uses"])
    assert_equal("", job.dig("with", "reuse_artifact_id").to_s)
    assert_equal("archive-check", job.dig("with", "bundle_name"))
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

  # Clippy runs beside the Rust tests rather than before them, and still gates the CI aggregate.
  def test_ci_runs_clippy_as_its_own_required_job
    jobs = YAML.safe_load(ci_workflow).fetch("jobs")
    clippy = jobs.fetch("clippy")

    assert_nil(clippy["needs"])
    assert_equal("cargo clippy --all-targets -- -D warnings", steps_named(clippy).fetch("Run Clippy")["run"])
    refute(steps_named(jobs.fetch("rust-contract")).key?("Run Clippy"))
    assert_includes(jobs.fetch("ci")["needs"], "clippy")
    aggregate = steps_named(jobs.fetch("ci")).fetch("Enforce aggregate success")
    assert_equal("${{ needs.clippy.result }}", aggregate.dig("env", "CLIPPY_RESULT"))
    assert_includes(aggregate["run"], "\"clippy:$CLIPPY_RESULT\"")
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
    assert_includes(release_workflow, "run: ./scripts/release-docker-image candidate")
    assert_includes(release_workflow, "run: ./scripts/release-docker-image rehearse")
    assert_includes(release_workflow, "run: ./scripts/stage-github-release --assets-dir \"$PWD/dist\"")
    assert_includes(release_workflow, "run: ./scripts/render-release-notes --version \"$RELEASE_VERSION\" --with-archives --image-digest \"$IMAGE_DIGEST\" > /tmp/release-notes.md")
    refute_includes(release_workflow, "upsert-github-release")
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
    assert_includes(images_workflow, "username: ${{ vars.DOCKER_USERNAME }}")
    assert_includes(images_workflow, "password: ${{ secrets.DOCKER_TOKEN }}")
  end

  def test_images_workflow_splits_native_publish_by_architecture_before_merge
    assert_includes(images_workflow, "publish-amd64:\n    name: Publish Docker Hub amd64 image")
    assert_includes(images_workflow, "publish-arm64:\n    name: Publish Docker Hub arm64 image")
    assert_includes(images_workflow, "merge:\n    name: Merge trusted Docker Hub image lineage")
    assert_includes(images_workflow, "publish-amd64:\n    name: Publish Docker Hub amd64 image\n    if: github.event.workflow_run.conclusion == 'success' && github.event.workflow_run.event == 'push'\n    runs-on: ubuntu-26.04")
    assert_includes(images_workflow, "publish-arm64:\n    name: Publish Docker Hub arm64 image\n    if: github.event.workflow_run.conclusion == 'success' && github.event.workflow_run.event == 'push'\n    runs-on: ubuntu-26.04-arm")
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

  def test_images_workflow_pushes_per_architecture_images_by_digest_without_tags
    %w[amd64 arm64].each do |arch|
      job = images_jobs.fetch("publish-#{arch}")
      publish = steps_named(job).fetch("Publish trusted #{arch} image lineage").fetch("with")

      assert_equal("type=image,name=docker.io/runewarp/runewarp,push-by-digest=true,name-canonical=true,push=true", publish["outputs"])
      refute(publish.key?("push"), "publish-#{arch} must push through outputs, not the push input")
      refute(publish.key?("tags"), "publish-#{arch} must not create per-architecture tags")
      refute(steps_named(job).key?("Derive main-image refs"), "publish-#{arch} needs no tag refs")
    end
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
    assert_includes(nix_workflow, "runner: ubuntu-26.04")
    assert_includes(nix_workflow, "runner: ubuntu-26.04-arm")
    assert_includes(nix_workflow, "runs-on: ubuntu-26.04")
    refute_includes(nix_workflow, "ubuntu-latest")
    refute_includes(nix_workflow, "ubuntu-24.04-arm")
  end

  # Pull requests read trusted main's Buildx cache and write none, so the cache budget stays with main.
  def test_ci_and_images_share_the_trusted_main_docker_cache_scope
    assert_includes(ci_workflow, "TRUSTED_MAIN_DOCKER_CACHE_FROM: type=gha,scope=main-docker")
    assert_includes(ci_workflow, "TRUSTED_MAIN_DOCKER_CACHE_TO: type=gha,scope=main-docker,mode=max")
    flags = steps_named(YAML.safe_load(ci_workflow).fetch("jobs").fetch("docker-contract")).fetch("Derive Docker cache flags")["run"]
    pull_request, trusted = flags.split("else", 2)
    assert_includes(pull_request, "printf 'RUNEWARP_DOCKER_BUILD_FLAGS=--cache-from %s\\n'")
    assert_includes(pull_request, "\"$TRUSTED_MAIN_DOCKER_CACHE_FROM\"")
    refute_includes(pull_request, "--cache-to")
    refute_includes(ci_workflow, "scope=pr-")
    assert_includes(trusted, "printf 'RUNEWARP_DOCKER_BUILD_FLAGS=--cache-from %s --cache-to %s\\n'")
    assert_includes(trusted, "\"$TRUSTED_MAIN_DOCKER_CACHE_TO\"")

    assert_includes(images_workflow, "cache-from: ${{ env.TRUSTED_MAIN_DOCKER_CACHE_FROM }}")
    assert_includes(images_workflow, "cache-to: ${{ env.TRUSTED_MAIN_DOCKER_CACHE_TO }}")
  end

  # Pull requests restore trusted main's per-job Rust cache and save none of their own; main
  # pushes restore and save it. Each job keeps its own key, so a fast job can't claim one with a
  # near-empty target/.
  def test_ci_rust_caches_are_saved_only_by_trusted_main
    jobs = YAML.safe_load(ci_workflow).fetch("jobs")
    cached = jobs.select { |_id, job| Array(job["steps"]).any? { |step| step["uses"].to_s.start_with?("actions/cache") } }

    assert_equal(%w[install-path-linux install-path-macos package-readiness rust-contract clippy], cached.keys)
    cached.each do |id, job|
      steps = steps_named(job)
      restore = steps.fetch("Restore Rust build cache")
      save = steps.fetch("Restore and save Rust build cache")
      key = "${{ runner.os }}-rust-ci-#{id}-trusted-main-${{ hashFiles('Cargo.lock') }}"

      assert_equal("github.event_name == 'pull_request'", restore["if"])
      assert_match(%r{\Aactions/cache/restore@\h{40}\z}, restore["uses"])
      assert_equal("github.event_name != 'pull_request'", save["if"])
      assert_match(%r{\Aactions/cache@\h{40}\z}, save["uses"])
      [restore, save].each do |step|
        assert_equal(key, step.dig("with", "key"))
        assert_equal("${{ runner.os }}-rust-ci-#{id}-trusted-main-\n", step.dig("with", "restore-keys"))
        assert_includes(step.dig("with", "path"), "${{ env.RUST_DEPENDENCY_CACHE_PATHS }}")
      end
    end
    refute_includes(ci_workflow, "RUST_CACHE_SCOPE")
  end

  # Pull requests can read every trusted-main cache, so nothing that writes one may build with a secret.
  def test_caches_pull_requests_can_read_hold_no_secrets
    builds = images_jobs.values.flat_map { |job| Array(job["steps"]) }.select { |step| step["uses"].to_s.start_with?("docker/build-push-action@") }

    refute_empty(builds)
    builds.each do |step|
      refute(step.fetch("with").key?("secrets"), "#{step['name']} must not pass build secrets")
      refute(step.fetch("with").key?("secret-files"), "#{step['name']} must not pass build secret files")
      refute(step.fetch("with").key?("secret-envs"), "#{step['name']} must not pass build secret envs")
      assert_equal("RUNEWARP_BUILD_COMMIT=${{ github.event.workflow_run.head_sha }}", step.dig("with", "build-args").strip)
    end
    assert_equal(["ARG RUNEWARP_BUILD_COMMIT"], dockerfile.lines.map(&:strip).grep(/\AARG\b/))
    refute_match(/--mount=type=secret/, dockerfile)
    refute_match(/\bsecrets\b/, ci_workflow, "CI writes trusted-main caches and must use no secrets anywhere, workflow env included")
  end

  # Release rehearsals and manual Publish runs start from main, so the release-scoped Rust caches
  # they save are readable by pull requests too. Their jobs hold the crates.io token only in the
  # publish step's own env, never where the cached build could see it.
  def test_release_cache_writers_keep_secrets_out_of_the_cached_build
    writers = { "release.yml" => release_workflow, "publish.yml" => publish_workflow }.flat_map do |name, text|
      workflow = YAML.safe_load(text)
      refute_match(/\bsecrets\b/, YAML.dump(workflow["env"]), "#{name} workflow env must hold no secrets")
      workflow.fetch("jobs").select { |_id, job| Array(job["steps"]).any? { |step| step["uses"].to_s.start_with?("actions/cache") } }
              .map { |id, job| ["#{name}/#{id}", job] }
    end

    assert_equal(%w[release.yml/crate-release publish.yml/crates publish.yml/crates-dry-run], writers.map(&:first))
    writers.each do |id, job|
      refute_match(/\bsecrets\b/, YAML.dump(job.reject { |key, _| key == "steps" }), "#{id} must hold no secrets at job level")
      job.fetch("steps").each do |step|
        next unless YAML.dump(step).match?(/\bsecrets\b/)

        assert_equal("Publish crate to crates.io", step["name"], "#{id}: only the publish step may see a secret")
        assert_equal("${{ secrets.CARGO_REGISTRY_TOKEN }}", step.dig("env", "CARGO_REGISTRY_TOKEN"))
      end
    end
  end

  # Documentation builds beside Clippy, off the Rust tests' critical path.
  def test_ci_builds_documentation_in_the_clippy_job
    jobs = YAML.safe_load(ci_workflow).fetch("jobs")

    assert_equal("cargo doc --no-deps", steps_named(jobs.fetch("clippy")).fetch("Build documentation")["run"])
    refute(steps_named(jobs.fetch("rust-contract")).key?("Build documentation"))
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

  def test_release_workflow_runs_only_cargo_publish_dry_run_without_mode_publish_or_version_tag_writes
    workflow = YAML.safe_load(release_workflow)
    mode_options = workflow.fetch(true).dig("workflow_dispatch", "inputs", "mode", "options")

    assert_equal(["rehearsal"], mode_options)
    refute_includes(release_workflow, "inputs.mode == 'publish'")
    refute_includes(release_workflow, "CARGO_REGISTRY_TOKEN")
    refute_includes(release_workflow, "release-docker-image promote")
    refute_match(/cargo publish (?!.*--dry-run)/, release_workflow)

    crate_job = release_jobs.fetch("crate-release")
    assert_nil(crate_job["environment"], "crate dry-run in release.yml must not use release environment")
    assert_includes(release_workflow, "- name: Check whether crates.io publishing is paused\n        id: crate-publishing\n        run: ./scripts/check-crates-io-publishing")
    assert_includes(release_workflow, "- name: Dry-run crate publish\n        if: steps.crate-publishing.outputs.paused != 'true'")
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
      prune-docker-commit-tags
      publish-aur-package
      publish-homebrew-tap
      release-archives
      release-docker-image
      render-aur-package
      render-homebrew-formula
      render-release-notes
      resolve-images-lineage
      resolve-release-metadata
      smoke-homebrew-service
      stage-github-release
      test-automation
      validate-release-gates
      validate-release-metadata
      verify-published-packages
      verify-published-release
      write-release-summary
    ]
    scripts_dir = File.join(REPO_ROOT, "scripts")
    public_entrypoints = Dir.children(scripts_dir).select { |entry| File.file?(File.join(scripts_dir, entry)) }.sort

    assert_equal(expected_entrypoints, public_entrypoints)
    refute(public_entrypoints.any? { |entry| entry.include?("_") || entry.end_with?(".rb") })
  end

  def test_release_workflow_preserves_candidate_ordering
    assert_includes(release_workflow, "steps:\n      - name: Check out the repository\n        uses: actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd # v6.0.2")
    assert_equal(%w[gate], release_jobs.fetch("crate-release").fetch("needs"))
    assert_equal(%w[gate], release_jobs.fetch("archives").fetch("needs"))
    assert_equal(%w[gate], release_jobs.fetch("docker-rehearsal").fetch("needs"))
    assert_equal("github.event_name == 'workflow_dispatch'", release_jobs.fetch("docker-rehearsal").fetch("if"))
    assert_nil(release_jobs.fetch("docker-rehearsal")["environment"])
    assert_equal(%w[gate crate-release archives], release_jobs.fetch("docker-candidate").fetch("needs"))
    assert_equal("github.event_name == 'push'", release_jobs.fetch("docker-candidate").fetch("if"))
    assert_equal(%w[gate archives docker-candidate], release_jobs.fetch("archive-attest").fetch("needs"))
    assert_equal(%w[gate crate-release archives homebrew-candidate aur-candidate docker-candidate archive-attest], release_jobs.fetch("github-release").fetch("needs"))
  end

  def test_release_workflow_verifies_prebuilt_main_images_without_rebuilding
    assert_includes(release_workflow, "run: ./scripts/release-docker-image candidate")
    refute_includes(release_workflow, "docker/build-push-action")
    refute_includes(release_workflow, "Build amd64 release image")
    refute_includes(release_workflow, "Build arm64 release image")
  end

  def test_release_workflow_requires_successful_images_proof_for_the_release_commit
    gate = release_jobs.fetch("gate")
    images_step = gate.fetch("steps").find { |step| step["name"] == "Resolve trusted Images lineage" }

    refute_nil(images_step)
    assert_equal("images-lineage", images_step["id"])
    assert_nil(images_step["if"], "both tag runs and rehearsal resolve the commit's recorded Images lineage")
    assert_equal("./scripts/resolve-images-lineage", images_step["run"])
    assert_equal("${{ steps.release-source.outputs.release_commit }}", images_step.dig("env", "COMMIT_SHA"))
    assert_equal("${{ steps.images-lineage.outputs.images_lineages }}", gate.dig("outputs", "images_lineages"))
    refute_includes(release_workflow, "CHECK_NAME: Images")
  end

  def test_release_workflow_accepts_ci_proof_only_from_the_ci_push_workflow
    assert_includes(release_workflow, "- name: Verify prior green CI")
    assert_includes(release_workflow, "CHECK_NAME: CI\n          WORKFLOW_PATH: .github/workflows/ci.yml\n          WORKFLOW_EVENT: push\n        run: ./scripts/check-github-check-run")
  end

  def test_release_workflow_accepts_nix_proof_only_from_the_nix_push_workflow
    gate_steps = steps_named(release_jobs.fetch("gate"))
    nix_step = gate_steps.fetch("Verify prior green Nix")

    assert_equal("steps.release-metadata.outputs.workflow_mode == 'candidate'", nix_step["if"])
    assert_equal("./scripts/check-github-check-run", nix_step["run"])
    assert_equal("Nix", nix_step.dig("env", "CHECK_NAME"))
    assert_equal(".github/workflows/nix.yml", nix_step.dig("env", "WORKFLOW_PATH"))
    assert_equal("push", nix_step.dig("env", "WORKFLOW_EVENT"))
    assert_equal("${{ steps.release-source.outputs.release_commit }}", nix_step.dig("env", "COMMIT_SHA"))
  end

  def test_release_workflow_checks_public_tag_via_nix_on_all_three_systems
    nix_tag = release_jobs.fetch("nix-tag-check")
    matrix = nix_tag.dig("strategy", "matrix", "include")

    assert_equal(["gate"], nix_tag["needs"])
    assert_equal("github.event_name == 'push'", nix_tag["if"])
    assert_equal({ "contents" => "read" }, nix_tag["permissions"])
    assert_equal("${{ matrix.runner }}", nix_tag["runs-on"])
    assert_equal(
      [
        { "system" => "x86_64-linux", "runner" => "ubuntu-26.04" },
        { "system" => "aarch64-linux", "runner" => "ubuntu-26.04-arm" },
        { "system" => "aarch64-darwin", "runner" => "macos-26" }
      ],
      matrix
    )
    install_step = steps_named(nix_tag).fetch("Install Nix")
    assert_match(%r{\ADeterminateSystems/nix-installer-action@\h{40}\z}, install_step["uses"])
    run_step = steps_named(nix_tag).fetch("Verify public Nix tag")
    assert_includes(run_step["run"], 'nix run "github:${REPOSITORY}/${RELEASE_TAG}" -- --version')
    assert_equal("${{ needs.gate.outputs.release_tag }}", run_step.dig("env", "RELEASE_TAG"))
    assert_equal("${{ needs.gate.outputs.release_version }}", run_step.dig("env", "RELEASE_VERSION"))
  end

  def test_nix_workflow_runs_flake_check_and_version_smoke_on_three_platforms_with_aggregate_job
    workflow = YAML.safe_load(nix_workflow)
    triggers = workflow.fetch(true) # YAML reads the bare `on` key as true
    concurrency = workflow.fetch("concurrency")

    assert_equal("Nix", workflow["name"])
    assert_equal({ "branches" => ["main"] }, triggers["push"])
    assert_equal(
      %w[flake.nix flake.lock Cargo.toml Cargo.lock build.rs .github/workflows/nix.yml],
      triggers.dig("pull_request", "paths")
    )
    assert_equal({ "contents" => "read" }, workflow["permissions"])
    assert_equal("nix-${{ github.event.pull_request.number || github.sha }}", concurrency["group"])
    assert_equal("${{ github.event_name == 'pull_request' }}", concurrency["cancel-in-progress"])

    platform = nix_jobs.fetch("platform")
    platform_steps = steps_named(platform)

    assert_equal("Nix (${{ matrix.system }})", platform["name"])
    assert_equal("${{ matrix.runner }}", platform["runs-on"])
    assert_equal(false, platform.dig("strategy", "fail-fast"))
    assert_equal(
      [
        { "system" => "x86_64-linux", "runner" => "ubuntu-26.04" },
        { "system" => "aarch64-linux", "runner" => "ubuntu-26.04-arm" },
        { "system" => "aarch64-darwin", "runner" => "macos-26" }
      ],
      platform.dig("strategy", "matrix", "include")
    )
    assert_match(%r{\ADeterminateSystems/nix-installer-action@\h{40}\z}, platform_steps.fetch("Install Nix")["uses"])
    assert_includes(platform_steps.fetch("Run nix flake check")["run"], "nix flake check")
    assert_includes(platform_steps.fetch("Verify nix run --version")["run"], "nix run . -- --version")

    aggregate = nix_jobs.fetch("nix")
    assert_equal("Nix", aggregate["name"])
    assert_equal("always()", aggregate["if"])
    assert_equal(["platform"], aggregate["needs"])

    enforce_step = steps_named(aggregate).fetch("Enforce aggregate success")
    assert_equal("${{ needs.platform.result }}", enforce_step.dig("env", "PLATFORM_RESULT"))

    _stdout, _stderr, status = Open3.capture3({ "PLATFORM_RESULT" => "success" }, "bash", "-euo", "pipefail", "-c", enforce_step["run"])
    assert(status.success?, "aggregate job must succeed when all platform jobs succeed")

    %w[failure skipped cancelled].each do |result|
      _stdout, stderr, status = Open3.capture3({ "PLATFORM_RESULT" => result }, "bash", "-euo", "pipefail", "-c", enforce_step["run"])
      refute(status.success?, "aggregate job must fail when platform job finishes with #{result}")
      assert_includes(stderr, "platform finished with #{result}")
    end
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

  # Signing and verification must agree on one cosign version (v3, which writes and
  # reads Sigstore bundles as OCI referrers).
  def test_every_cosign_install_uses_the_same_pinned_installer
    installs = { "images" => images_jobs, "release" => release_jobs, "publish" => publish_jobs }.flat_map do |workflow, jobs|
      jobs.flat_map do |job_name, job|
        job.fetch("steps", []).filter_map do |step|
          ["#{workflow}/#{job_name}", step["uses"]] if step["uses"].to_s.start_with?("sigstore/cosign-installer@")
        end
      end
    end

    assert_equal(
      %w[images/merge release/docker-candidate publish/verify-release publish/docker publish/docker-dry-run].sort,
      installs.map(&:first).sort
    )
    installs.each do |site, uses|
      assert_equal("sigstore/cosign-installer@881c63bd87e38389154debd8331404ce7ca8a3ab", uses, site)
    end
    [images_workflow, release_workflow, publish_workflow].each do |workflow|
      workflow.scan(/sigstore\/cosign-installer@\S+ # (\S+)/).each { |(version)| assert_equal("v4.1.4", version) }
    end
  end

  def test_images_workflow_merge_job_signs_and_verifies_the_merged_index_by_digest
    merge_job = images_jobs.fetch("merge")
    merge_steps = merge_job.fetch("steps")
    step_names = merge_steps.map { |step| step["name"] }
    steps = steps_named(merge_job)

    assert_equal({ "contents" => "read", "id-token" => "write" }, merge_job["permissions"])
    id_token_jobs = images_jobs.select { |_name, job| job.dig("permissions", "id-token") == "write" }.keys
    assert_equal(["merge"], id_token_jobs)

    sign_step = steps.fetch("Sign and verify merged main image")
    assert_operator(step_names.index("Merge trusted main image lineage"), :<, step_names.index("Sign and verify merged main image"))
    assert_operator(step_names.index("Install cosign"), :<, step_names.index("Sign and verify merged main image"))
    assert_nil(sign_step["if"])
    assert_nil(sign_step["continue-on-error"])
    assert_equal("./scripts/release-docker-image sign-main", sign_step["run"])
    assert_equal(
      {
        "REPOSITORY" => "${{ github.repository }}",
        "IMAGE_REPOSITORY" => "${{ env.IMAGE_REPOSITORY }}",
        "IMAGE_DIGEST" => "${{ steps.merge.outputs.digest }}"
      },
      sign_step["env"]
    )
    merge_steps.each do |step|
      refute_match(/cosign sign/, step["run"].to_s, "signing must go through ./scripts/release-docker-image sign-main")
    end

    assert_equal(
      '^https://github\.com/runewarp/runewarp/\.github/workflows/images\.yml@refs/heads/main$',
      Runewarp::ImageLineage.images_signing_identity_pattern("runewarp/runewarp")
    )
    assert_equal("https://token.actions.githubusercontent.com", Runewarp::ImageLineage::SIGNING_ISSUER)
  end

  def test_release_workflow_verifies_and_signs_candidate_through_one_docker_candidate_step
    docker_job = release_jobs.fetch("docker-candidate")
    docker_steps = docker_job.fetch("steps")
    candidate_step = docker_steps.find { |step| step["run"] == "./scripts/release-docker-image candidate" }

    refute_nil(candidate_step)
    assert_equal("release-image", candidate_step["id"])
    assert_equal(
      {
        "REPOSITORY" => "${{ github.repository }}",
        "IMAGE_REPOSITORY" => "${{ needs.gate.outputs.image_repository }}",
        "IMAGES_LINEAGES" => "${{ needs.gate.outputs.images_lineages }}",
        "DOCKER_TAGS" => "${{ needs.gate.outputs.docker_tags }}",
        "RELEASE_COMMIT" => "${{ needs.gate.outputs.release_commit }}",
        "RELEASE_VERSION" => "${{ needs.gate.outputs.release_version }}",
        "RELEASE_TAG" => "${{ needs.gate.outputs.release_tag }}"
      },
      candidate_step["env"]
    )
    assert_equal({ "contents" => "read", "id-token" => "write" }, docker_job.fetch("permissions"))
    assert_equal("release", docker_job["environment"])
    assert_equal("${{ steps.release-image.outputs.digest }}", docker_job.dig("outputs", "digest"))
    assert_equal("${{ steps.release-image.outputs.image_ref }}", docker_job.dig("outputs", "image_ref"))
    assert_equal("${{ steps.release-image.outputs.signature_verified }}", docker_job.dig("outputs", "signature_verified"))
    docker_steps.each do |step|
      refute_match(/cosign sign/, step["run"].to_s, "signing must go through ./scripts/release-docker-image candidate")
    end
  end

  def test_publish_workflow_triggers_inputs_and_prerelease_skip
    workflow = YAML.safe_load(publish_workflow)
    triggers = workflow.fetch(true)

    assert_equal("Publish", workflow["name"])
    assert_equal({ "types" => ["published"] }, triggers["release"])
    inputs = triggers.dig("workflow_dispatch", "inputs")
    assert_equal(%w[allow_create dry_run release_tag targets], inputs.keys.sort)
    assert_equal("boolean", inputs.dig("allow_create", "type"))
    assert_equal(false, inputs.dig("allow_create", "default"))
    assert_equal("string", inputs.dig("release_tag", "type"))
    assert_equal(true, inputs.dig("release_tag", "required"))
    assert_equal("string", inputs.dig("targets", "type"))
    assert_equal("docker,crates,homebrew,aur,verify", inputs.dig("targets", "default"))
    assert_equal("boolean", inputs.dig("dry_run", "type"))
    assert_equal(true, inputs.dig("dry_run", "default"))

    verify = publish_jobs.fetch("verify-release")
    assert_includes(verify["if"], "!github.event.release.prerelease")
    assert_includes(verify["if"], "!github.event.release.draft")
    assert_includes(verify["if"], "startsWith(github.event.release.tag_name, 'v')")
    assert_equal({ "contents" => "read", "attestations" => "read" }, verify["permissions"])
    assert_nil(verify["environment"])
  end

  def test_publish_workflow_environments_permissions_concurrency_needs_and_if_conditions
    docker = publish_jobs.fetch("docker")
    docker_dry = publish_jobs.fetch("docker-dry-run")
    crates = publish_jobs.fetch("crates")
    crates_dry = publish_jobs.fetch("crates-dry-run")
    verify_pub = publish_jobs.fetch("verify-published")

    assert_equal(["verify-release"], docker["needs"])
    assert_equal("release", docker["environment"])
    assert_equal({ "group" => "publish-docker", "cancel-in-progress" => false }, docker["concurrency"])
    assert_equal({ "contents" => "read" }, docker["permissions"])
    assert_equal("needs.verify-release.outputs.should_publish == 'true' && needs.verify-release.outputs.run_docker == 'true' && needs.verify-release.outputs.dry_run == 'false'", docker["if"])

    assert_equal(["verify-release"], docker_dry["needs"])
    assert_nil(docker_dry["environment"], "dry run must not use release environment")
    assert_equal("needs.verify-release.outputs.should_publish == 'true' && needs.verify-release.outputs.run_docker == 'true' && needs.verify-release.outputs.dry_run == 'true'", docker_dry["if"])
    refute_includes(YAML.dump(docker_dry), "secrets.")

    assert_equal(["verify-release"], crates["needs"])
    assert_equal("release", crates["environment"])
    assert_equal({ "group" => "publish-crates", "cancel-in-progress" => false }, crates["concurrency"])
    assert_equal({ "contents" => "read" }, crates["permissions"])
    assert_equal("needs.verify-release.outputs.should_publish == 'true' && needs.verify-release.outputs.run_crates == 'true' && needs.verify-release.outputs.dry_run == 'false'", crates["if"])
    crates_source = steps_named(crates).fetch("Check out release source")
    assert_equal("${{ needs.verify-release.outputs.release_commit }}", crates_source.dig("with", "ref"))
    assert_includes(steps_named(crates).fetch("Publish crate to crates.io")["if"], "steps.crate-publishing.outputs.paused != 'true'")
    assert_includes(steps_named(crates).fetch("Publish crate to crates.io")["if"], "steps.crate-status.outputs.exists != 'true'")

    assert_equal(["verify-release"], crates_dry["needs"])
    assert_nil(crates_dry["environment"], "dry run must not use release environment")
    assert_equal("needs.verify-release.outputs.should_publish == 'true' && needs.verify-release.outputs.run_crates == 'true' && needs.verify-release.outputs.dry_run == 'true'", crates_dry["if"])
    refute_includes(YAML.dump(crates_dry), "secrets.")

    assert_equal(%w[verify-release docker docker-dry-run crates crates-dry-run], verify_pub["needs"])
    assert_equal("${{ always() && !cancelled() && needs.verify-release.result == 'success' && needs.verify-release.outputs.should_publish == 'true' && needs.verify-release.outputs.run_verify == 'true' }}", verify_pub["if"])
    assert_nil(verify_pub["environment"])
    assert_equal({ "contents" => "read" }, verify_pub["permissions"])
    assert_equal(LINUX_LEGS, verify_pub.dig("strategy", "matrix", "include"))
    assert_includes(steps_named(verify_pub).fetch("Verify published archives and packages")["run"], "./scripts/verify-published-packages")
    # No runner executes AArch32 code, so the armv7 leg probes under QEMU on an x86-64 runner.
    qemu = steps_named(verify_pub).fetch("Set up QEMU for armv7")
    assert_equal("matrix.target == '#{ARMV7}'", qemu["if"])
    assert_equal(SETUP_QEMU_ACTION, qemu["uses"])
    assert_equal({ "image" => BINFMT_IMAGE, "platforms" => "arm", "cache-image" => false }, qemu["with"])
    names = verify_pub.fetch("steps").map { |step| step["name"] }
    assert_operator(names.index("Set up QEMU for armv7"), :<, names.index("Verify published archives and packages"))
    assert_includes(steps_named(verify_pub).fetch("Verify published Docker version tags")["run"], "./scripts/release-docker-image verify-published")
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

  def test_prune_docker_tags_workflow_runs_on_main_pushes_and_deletes
    workflow = YAML.safe_load(prune_docker_tags_workflow)
    triggers = workflow.fetch(true)

    assert_equal("Prune Docker tags", workflow["name"])
    assert_equal({ "push" => { "branches" => ["main"] } }, triggers)
    assert_equal({ "contents" => "read" }, workflow["permissions"])
    assert_equal({ "group" => "prune-docker-tags", "cancel-in-progress" => false }, workflow["concurrency"])
    assert_equal(["prune"], prune_docker_tags_jobs.keys)

    job = prune_docker_tags_jobs.fetch("prune")
    assert_nil(job["if"])
    assert_equal("release", job["environment"])
    assert_equal({ "contents" => "write" }, job["permissions"], "contents: write is required for GITHUB_TOKEN to list draft releases")
    step = steps_named(job).fetch("Prune Docker Hub commit tags")
    assert_equal("./scripts/prune-docker-commit-tags --delete", step["run"])
    assert_equal("${{ vars.DOCKER_USERNAME }}", step.dig("env", "DOCKER_USERNAME"))
    assert_equal("${{ secrets.DOCKER_TOKEN }}", step.dig("env", "DOCKER_TOKEN"))
    assert_equal("refs/heads/main", steps_named(job).fetch("Check out the repository").dig("with", "ref"))
  end

  def test_release_homebrew_candidate_matrix_and_staging_gate
    candidate = release_jobs.fetch("homebrew-candidate")
    stage = release_jobs.fetch("github-release")

    assert_equal(%w[gate archives], candidate["needs"])
    assert_nil(candidate["if"], "homebrew-candidate must run on both tag push and rehearsal")
    assert_nil(candidate["environment"])
    assert_equal({ "contents" => "read", "actions" => "read" }, candidate["permissions"])
    refute_includes(YAML.dump(candidate), "secrets.")
    assert_equal(
      [
        { "target" => "x86_64-unknown-linux-gnu", "runner" => "ubuntu-26.04" },
        { "target" => "aarch64-unknown-linux-gnu", "runner" => "ubuntu-26.04-arm" },
        { "target" => "aarch64-apple-darwin", "runner" => "macos-26" }
      ],
      candidate.dig("strategy", "matrix", "include")
    )

    steps = steps_named(candidate)
    download = steps.fetch("Download verified release archives")
    assert_equal("${{ needs.archives.outputs.bundle_artifact_id }}", download.dig("with", "artifact-ids"))
    assert_equal("${{ needs.archives.outputs.bundle_run_id }}", download.dig("with", "run-id"))
    assert_equal("error", download.dig("with", "digest-mismatch"))

    validate_run = steps.fetch("Validate Homebrew candidate formula")["run"]
    assert_includes(validate_run, "./scripts/render-homebrew-formula")
    assert_includes(validate_run, "file://$PWD/dist")
    assert_includes(validate_run, "brew install")
    assert_includes(validate_run, "brew test")
    assert_includes(validate_run, "brew audit --strict")
    assert_homebrew_style_and_macos_service_smoke(validate_run)
    assert_includes(validate_run, "brew uninstall")

    assert_includes(stage["needs"], "homebrew-candidate")
    assert_includes(stage["if"], "needs.homebrew-candidate.result == 'success'")
  end

  # Style and audit run on every target; the live `brew services` run needs launchd, so only
  # macOS runs it, between install and uninstall.
  def assert_homebrew_style_and_macos_service_smoke(run)
    assert_includes(run, "brew style runewarp/candidate/runewarp")
    smoke = "./scripts/smoke-homebrew-service --formula runewarp/candidate/runewarp"
    assert_includes(run, "if [ \"$RUNNER_OS\" = \"macOS\" ]; then\n  #{smoke}\nfi")
    assert_operator(run.index("brew install runewarp/candidate/runewarp"), :<, run.index(smoke))
    assert_operator(run.index(smoke), :<, run.index("brew uninstall runewarp/candidate/runewarp"))
  end

  def test_archive_check_runs_homebrew_candidate_and_head_on_formula_change_and_weekly_schedule
    workflow = YAML.safe_load(archive_check_workflow)
    triggers = workflow.fetch(true)
    paths = triggers.dig("pull_request", "paths")
    jobs = workflow.fetch("jobs")

    %w[
      packaging/homebrew/runewarp.rb.erb
      scripts/render-homebrew-formula
      scripts/lib/runewarp/homebrew.rb
      scripts/smoke-homebrew-service
      scripts/lib/runewarp/homebrew_service_smoke.rb
    ].each do |path|
      assert_includes(paths, path)
    end
    refute_empty(Array(triggers["schedule"]), "archive-check must include a weekly schedule for --HEAD")

    candidate = jobs.fetch("homebrew-candidate")
    assert_nil(candidate["if"], "homebrew-candidate runs for every Archive check trigger")
    assert_equal(%w[source archives], candidate["needs"])
    assert_equal(
      [
        { "target" => "x86_64-unknown-linux-gnu", "runner" => "ubuntu-26.04" },
        { "target" => "aarch64-unknown-linux-gnu", "runner" => "ubuntu-26.04-arm" },
        { "target" => "aarch64-apple-darwin", "runner" => "macos-26" }
      ],
      candidate.dig("strategy", "matrix", "include")
    )
    candidate_run = steps_named(candidate).fetch("Validate Homebrew candidate formula")["run"]
    assert_includes(candidate_run, "brew audit --strict")
    assert_homebrew_style_and_macos_service_smoke(candidate_run)

    head_job = jobs.fetch("homebrew-head")
    assert_equal(
      [
        { "target" => "x86_64-unknown-linux-gnu", "runner" => "ubuntu-26.04" },
        { "target" => "aarch64-apple-darwin", "runner" => "macos-26" }
      ],
      head_job.dig("strategy", "matrix", "include")
    )
    assert_includes(head_job["if"], "github.event_name == 'schedule'")
    assert_includes(head_job["if"], "needs.source.outputs.formula_changed == 'true'")
    head_run = steps_named(head_job).fetch("Validate Homebrew HEAD formula")["run"]
    assert_includes(head_run, "brew install --HEAD")
    assert_includes(head_run, "brew test")
    assert_includes(head_run, "brew uninstall")
  end

  # Every main push, source-only ones included, and a weekly run build and smoke every release
  # target from main, the musl and armv7 ones included.
  def test_archive_check_builds_every_target_on_main_pushes_and_weekly
    workflow = YAML.safe_load(archive_check_workflow)
    triggers = workflow.fetch(true)
    jobs = workflow.fetch("jobs")

    assert_equal([{ "cron" => "23 4 * * 0" }], triggers["schedule"])
    assert_equal(["main"], triggers.dig("push", "branches"))
    assert_equal(%w[docs/** AGENTS.md CONTRIBUTING.md GLOSSARY.md], triggers.dig("push", "paths-ignore"))
    %w[README.md CHANGELOG.md LICENSE].each do |packaged|
      refute(triggers.dig("push", "paths-ignore").any? { |pattern| File.fnmatch?(pattern, packaged, File::FNM_PATHNAME) }, "main pushes that change #{packaged} must rebuild the archives that package it")
    end
    assert_equal(%w[pull_request push schedule], triggers.keys.sort, "no dispatch: a dispatched run would check out main's automation")
    %w[source archives homebrew-candidate aur-source-package aur-candidate].each do |id|
      assert_nil(jobs.fetch(id)["if"], "#{id} runs for every trigger")
    end
    assert_equal("./.github/workflows/archives.yml", jobs.fetch("archives")["uses"])
    checkouts = jobs.flat_map do |id, job|
      Array(job["steps"]).select { |step| step["uses"].to_s.start_with?("actions/checkout@") }.map { |step| [id, step.dig("with", "ref")] }
    end
    assert_equal(%w[source homebrew-candidate homebrew-head aur-source-package aur-candidate], checkouts.map(&:first))
    checkouts.each { |id, ref| assert_equal("${{ github.sha }}", ref, "#{id} must check out the event commit") }
  end

  # The weekly run has its own group, so a main push can't cancel the --HEAD check it carries.
  def test_archive_check_cancels_superseded_runs_per_pull_request_main_and_schedule
    concurrency = YAML.safe_load(archive_check_workflow).fetch("concurrency")

    assert_equal("archive-check-${{ github.event.pull_request.number || (github.event_name == 'schedule' && 'schedule') || github.ref }}", concurrency["group"])
    assert_equal(true, concurrency["cancel-in-progress"])
  end

  def test_publish_workflow_homebrew_publish_dry_run_and_verify_contracts
    verify_release = publish_jobs.fetch("verify-release")
    homebrew = publish_jobs.fetch("homebrew")
    homebrew_dry = publish_jobs.fetch("homebrew-dry-run")
    homebrew_verify = publish_jobs.fetch("homebrew-verify")

    assert_equal("${{ steps.verify.outputs.run_homebrew }}", verify_release.dig("outputs", "run_homebrew"))

    assert_equal(["verify-release"], homebrew["needs"])
    assert_equal("release", homebrew["environment"])
    assert_equal({ "group" => "publish-homebrew", "cancel-in-progress" => false }, homebrew["concurrency"])
    assert_equal({ "contents" => "read" }, homebrew["permissions"])
    assert_equal("needs.verify-release.outputs.should_publish == 'true' && needs.verify-release.outputs.run_homebrew == 'true' && needs.verify-release.outputs.dry_run == 'false'", homebrew["if"])

    hb_steps = steps_named(homebrew)
    token_step = hb_steps.fetch("Mint Homebrew tap token")
    assert_equal(TAP_TOKEN_ACTION, token_step["uses"])
    assert_equal("${{ vars.TAP_APP_ID }}", token_step.dig("with", "app-id"))
    assert_equal("${{ secrets.TAP_APP_PRIVATE_KEY }}", token_step.dig("with", "private-key"))
    assert_equal("runewarp", token_step.dig("with", "owner"))
    assert_equal("homebrew-tap", token_step.dig("with", "repositories"))
    assert_includes(hb_steps.fetch("Verify Homebrew tap access")["run"], "repos/runewarp/homebrew-tap")
    assert_includes(hb_steps.fetch("Publish Homebrew formula")["run"], "./scripts/publish-homebrew-tap")

    assert_equal(["verify-release"], homebrew_dry["needs"])
    assert_nil(homebrew_dry["environment"], "dry run must not use release environment")
    assert_equal("needs.verify-release.outputs.should_publish == 'true' && needs.verify-release.outputs.run_homebrew == 'true' && needs.verify-release.outputs.dry_run == 'true'", homebrew_dry["if"])
    refute_includes(YAML.dump(homebrew_dry), "secrets.")
    assert_includes(steps_named(homebrew_dry).fetch("Dry-run Homebrew formula")["run"], "./scripts/publish-homebrew-tap")
    assert_includes(steps_named(homebrew_dry).fetch("Dry-run Homebrew formula")["run"], "--dry-run")

    assert_equal(%w[verify-release homebrew], homebrew_verify["needs"])
    assert_nil(homebrew_verify["environment"])
    assert_equal({ "contents" => "read" }, homebrew_verify["permissions"])
    refute_includes(YAML.dump(homebrew_verify), "secrets.")
    assert_equal("needs.verify-release.outputs.should_publish == 'true' && needs.verify-release.outputs.run_homebrew == 'true' && needs.verify-release.outputs.dry_run == 'false' && needs.homebrew.result == 'success'", homebrew_verify["if"])
    assert_equal(
      [
        { "target" => "x86_64-unknown-linux-gnu", "runner" => "ubuntu-26.04" },
        { "target" => "aarch64-unknown-linux-gnu", "runner" => "ubuntu-26.04-arm" },
        { "target" => "aarch64-apple-darwin", "runner" => "macos-26" }
      ],
      homebrew_verify.dig("strategy", "matrix", "include")
    )
    verify_run = steps_named(homebrew_verify).fetch("Verify published Homebrew formula")["run"]
    assert_includes(verify_run, "brew install runewarp/tap/runewarp")
    assert_includes(verify_run, "brew uninstall runewarp/tap/runewarp")
  end

  def test_release_aur_candidate_and_staging_gate
    candidate = release_jobs.fetch("aur-candidate")
    stage = release_jobs.fetch("github-release")

    assert_equal(%w[gate archives aur-source-package], candidate["needs"])
    assert_nil(candidate["if"], "aur-candidate must run on both tag push and rehearsal")
    assert_nil(candidate["environment"])
    assert_equal("ubuntu-26.04", candidate["runs-on"])
    assert_equal(ARCH_CONTAINER_IMAGE, candidate.dig("container", "image"))
    assert_equal({ "contents" => "read", "actions" => "read" }, candidate["permissions"])
    refute_includes(YAML.dump(candidate), "secrets.")

    steps = steps_named(candidate)
    assert_includes(steps.fetch("Install Arch build and validation tools")["run"], "ruby-stdlib")
    download = steps.fetch("Download verified release archives")
    assert_equal("${{ needs.archives.outputs.bundle_artifact_id }}", download.dig("with", "artifact-ids"))
    assert_equal("${{ needs.archives.outputs.bundle_run_id }}", download.dig("with", "run-id"))
    assert_equal("error", download.dig("with", "digest-mismatch"))

    assert_equal("${{ github.event_name == 'workflow_dispatch' && needs.gate.outputs.release_source_ref || github.sha }}", steps.fetch("Check out release source").dig("with", "ref"))
    validate_run = steps.fetch("Validate AUR candidate packages")["run"]
    assert_equal(1, validate_run.scan('--repo-root "$PWD/release-source"').length)
    assert_unit_checks(validate_run, units_dir: '"$PWD/release-source/packaging/systemd"')
    assert_standalone_bin_removal(validate_run)
    assert_includes(validate_run, "useradd -m builder")
    assert_includes(validate_run, "./scripts/render-aur-package")
    assert_includes(validate_run, "file://$PWD/dist")
    assert_source_package_consumed(steps, validate_run)
    assert_includes(validate_run, "makepkg --printsrcinfo")
    assert_includes(validate_run, "runuser -u builder -- namcap")
    assert_includes(validate_run, "sha256sums_aarch64")
    assert_includes(validate_run, "pacman -U --noconfirm")
    assert_includes(validate_run, "--ask=4")
    assert_includes(validate_run, "pacman -Rns --noconfirm runewarp")

    assert_includes(stage["needs"], "aur-candidate")
    assert_includes(stage["if"], "needs.aur-candidate.result == 'success'")

    assert_source_package_job(release_jobs.fetch("aur-source-package"), needs: "gate", repo_root: '"$PWD/release-source"')
    assert_equal(
      "${{ github.event_name == 'workflow_dispatch' && needs.gate.outputs.release_source_ref || github.sha }}",
      steps_named(release_jobs.fetch("aur-source-package")).fetch("Check out release source").dig("with", "ref")
    )
  end

  # The runewarp source package compiles from the source commit alone, beside the archives, so
  # the candidate only installs it.
  def assert_source_package_job(job, needs:, repo_root:)
    assert_equal([needs], job["needs"])
    assert_nil(job["if"])
    assert_equal("ubuntu-26.04", job["runs-on"])
    assert_equal(ARCH_CONTAINER_IMAGE, job.dig("container", "image"))
    assert_equal({ "contents" => "read" }, job["permissions"])
    refute_includes(YAML.dump(job), "secrets.")
    steps = steps_named(job)
    assert_includes(steps.fetch("Install Arch build and validation tools")["run"], "rust")
    assert_equal(0, steps.fetch("Check out the repository").dig("with", "fetch-depth"))
    run = steps.fetch("Build the runewarp source package")["run"]
    assert_includes(run, "--package runewarp \\\n")
    assert_includes(run, "--repo-root #{repo_root}")
    assert_includes(run, "file://$work_dir/source.git")
    assert_includes(run, "${RELEASE_COMMIT}:refs/heads/release-candidate")
    assert_includes(run, "makepkg --printsrcinfo")
    assert_equal(2, run.scan("run_namcap \"").length, "namcap checks the PKGBUILD and the built package")
    assert_includes(run, "makepkg --noconfirm")
    upload = steps.fetch("Upload the runewarp source package")
    assert_equal("aur-source-package", upload.dig("with", "name"))
    assert_equal("error", upload.dig("with", "if-no-files-found"))
  end

  def assert_source_package_consumed(steps, run)
    assert_equal("aur-source-package", steps.fetch("Download the runewarp source package").dig("with", "name"))
    assert_includes(run, 'src_pkg="$(find "$PWD/aur-source-package"')
    refute_includes(run, "--package runewarp \\\n", "the candidate must not rebuild the source package")
    refute_includes(steps.fetch("Install Arch build and validation tools")["run"], "rust")
  end

  # runewarp-bin removes its own units before the conflict-replacement swap reinstalls it.
  def assert_standalone_bin_removal(run)
    removal = run.index("pacman -Rns --noconfirm runewarp-bin\n")
    refute_nil(removal, "runewarp-bin must be removed on its own")
    assert_operator(run.index('test ! -e "/usr/lib/systemd/system/$unit"', removal), :<, run.index("--ask=4"))
    assert_operator(run.index("pacman -U --noconfirm \"$bin_pkg\"", removal), :<, run.index("--ask=4"))
  end

  # Both units install from the release source's bytes and are gone after removal.
  def assert_unit_checks(run, units_dir:)
    assert_includes(run, "units_dir=#{units_dir}")
    assert_includes(run, 'cmp "$units_dir/$unit" "/usr/lib/systemd/system/$unit"')
    assert_includes(run, 'test ! -e "/usr/lib/systemd/system/$unit"')
    assert_operator(run.index('cmp "$units_dir/$unit"'), :<, run.rindex("pacman -Rns --noconfirm"))
    assert_operator(run.rindex('test ! -e "/usr/lib/systemd/system/$unit"'), :>, run.rindex("pacman -Rns --noconfirm"))
  end

  def test_archive_check_runs_aur_candidate_on_packaging_prs
    workflow = YAML.safe_load(archive_check_workflow)
    paths = workflow.fetch(true).dig("pull_request", "paths")
    jobs = workflow.fetch("jobs")

    %w[
      packaging/systemd/**
      packaging/aur/runewarp-bin/PKGBUILD.erb
      packaging/aur/runewarp/PKGBUILD.erb
      scripts/render-aur-package
      scripts/lib/runewarp.rb
      scripts/lib/runewarp/aur.rb
    ].each do |path|
      assert_includes(paths, path)
    end

    candidate = jobs.fetch("aur-candidate")
    assert_nil(candidate["if"])
    assert_equal(%w[source archives aur-source-package], candidate["needs"])
    assert_equal("ubuntu-26.04", candidate["runs-on"])
    assert_equal(ARCH_CONTAINER_IMAGE, candidate.dig("container", "image"))
    assert_nil(candidate["environment"])
    assert_equal({ "contents" => "read", "actions" => "read" }, candidate["permissions"])
    refute_includes(YAML.dump(candidate), "secrets.")

    assert_includes(steps_named(candidate).fetch("Install Arch build and validation tools")["run"], "ruby-stdlib")
    validate_run = steps_named(candidate).fetch("Validate AUR candidate packages")["run"]
    assert_unit_checks(validate_run, units_dir: '"$PWD/packaging/systemd"')
    assert_standalone_bin_removal(validate_run)
    assert_source_package_consumed(steps_named(candidate), validate_run)
    assert_source_package_job(jobs.fetch("aur-source-package"), needs: "source", repo_root: '"$PWD"')
    assert_includes(validate_run, "makepkg --printsrcinfo")
    assert_includes(validate_run, "runuser -u builder -- namcap")
    assert_includes(validate_run, "--ask=4")
    assert_includes(validate_run, "pacman -Rns --noconfirm runewarp")
  end

  def test_publish_workflow_aur_matrix_dry_run_concurrency_and_pinned_host_key
    verify_release = publish_jobs.fetch("verify-release")
    aur = publish_jobs.fetch("aur")
    aur_dry = publish_jobs.fetch("aur-dry-run")
    verify_pub = publish_jobs.fetch("verify-published")

    assert_equal("${{ steps.verify.outputs.run_aur }}", verify_release.dig("outputs", "run_aur"))

    assert_equal(["verify-release"], aur["needs"])
    assert_equal("release", aur["environment"])
    assert_equal({ "group" => "publish-aur", "cancel-in-progress" => false }, aur["concurrency"])
    assert_equal({ "contents" => "read" }, aur["permissions"])
    assert_equal("ubuntu-26.04", aur["runs-on"])
    assert_equal(ARCH_CONTAINER_IMAGE, aur.dig("container", "image"))
    assert_equal("needs.verify-release.outputs.should_publish == 'true' && needs.verify-release.outputs.run_aur == 'true' && needs.verify-release.outputs.dry_run == 'false'", aur["if"])
    assert_equal(%w[runewarp-bin runewarp], aur.dig("strategy", "matrix", "package"))
    assert_equal(1, aur.dig("strategy", "max-parallel"))

    aur_steps = steps_named(aur)
    assert_includes(aur_steps.fetch("Install Arch build and publish tools")["run"], "ruby-stdlib")
    validate_step = aur_steps.fetch("Validate AUR package")
    assert_includes(validate_step["run"], "makepkg --printsrcinfo")
    assert_includes(validate_step["run"], "runuser -u builder -- namcap")
    assert_includes(validate_step["run"], "pacman -U --noconfirm")
    assert_includes(validate_step["run"], "pacman -Rns --noconfirm")
    assert_unit_checks(validate_step["run"], units_dir: '"$PWD/release-source/packaging/systemd"')

    # Recovery dispatches run main's automation; the verified release commit picks the contract.
    [aur, aur_dry, verify_pub].each do |job|
      assert_equal("${{ needs.verify-release.outputs.release_commit }}", steps_named(job).fetch("Check out release source").dig("with", "ref"))
    end
    [aur_steps.fetch("Validate AUR package"), aur_steps.fetch("Publish AUR package"), steps_named(aur_dry).fetch("Validate AUR package"), steps_named(aur_dry).fetch("Dry-run AUR package publish")].each do |step|
      assert_equal(2, step["run"].scan('--repo-root "$PWD/release-source"').length, step["name"])
      refute_includes(step["run"], '--repo-root "$PWD" ')
    end
    assert_includes(steps_named(verify_pub).fetch("Verify published archives and packages")["run"], '--repo-root "$PWD/release-source"')

    publish_step = aur_steps.fetch("Publish AUR package")
    assert_equal("${{ secrets.AUR_SSH_PRIVATE_KEY }}", publish_step.dig("env", "AUR_SSH_PRIVATE_KEY"))
    assert_equal("${{ vars.AUR_ACCOUNT || 'dtcristo' }}", publish_step.dig("env", "AUR_ACCOUNT"))
    assert_includes(publish_step["run"], "./scripts/publish-aur-package")
    assert_equal("${{ github.event_name == 'workflow_dispatch' && inputs.allow_create && 'true' || 'false' }}", publish_step.dig("env", "AUR_ALLOW_CREATE"))
    assert_includes(publish_step["run"], %q{if [ "$AUR_ALLOW_CREATE" = true ]; then})
    assert_includes(publish_step["run"], %q{"${create_args[@]}"})

    assert_equal(["verify-release"], aur_dry["needs"])
    assert_nil(aur_dry["environment"], "dry run must not use release environment")
    assert_equal("ubuntu-26.04", aur_dry["runs-on"])
    assert_equal(ARCH_CONTAINER_IMAGE, aur_dry.dig("container", "image"))
    assert_equal("needs.verify-release.outputs.should_publish == 'true' && needs.verify-release.outputs.run_aur == 'true' && needs.verify-release.outputs.dry_run == 'true'", aur_dry["if"])
    assert_equal(%w[runewarp-bin runewarp], aur_dry.dig("strategy", "matrix", "package"))
    refute_includes(YAML.dump(aur_dry), "secrets.")
    assert_includes(steps_named(aur_dry).fetch("Install Arch build and validation tools")["run"], "ruby-stdlib")
    assert_includes(steps_named(aur_dry).fetch("Validate AUR package")["run"], "runuser -u builder -- namcap")
    dry_publish_step = steps_named(aur_dry).fetch("Dry-run AUR package publish")
    assert_includes(dry_publish_step["run"], "./scripts/publish-aur-package")
    assert_includes(dry_publish_step["run"], "--dry-run")
    assert_equal("${{ github.event_name == 'workflow_dispatch' && inputs.allow_create && 'true' || 'false' }}", dry_publish_step.dig("env", "AUR_ALLOW_CREATE"))
    assert_includes(dry_publish_step["run"], %q{if [ "$AUR_ALLOW_CREATE" = true ]; then})
    assert_includes(dry_publish_step["run"], %q{"${create_args[@]}"})

    refute_includes(verify_pub["needs"], "aur")
    refute_includes(verify_pub["needs"], "aur-dry-run")

    assert_equal("SHA256:RFzBCUItH9LZS0cKB5UE6ceAYhBD5C8GeOBip8Z11+4", Runewarp::Aur::AUR_SSH_HOST_KEY_FINGERPRINT)
    assert_equal(Runewarp::Aur::AUR_SSH_HOST_KEY_FINGERPRINT, Runewarp::Aur.host_key_fingerprint(Runewarp::Aur::AUR_SSH_HOST_KEY))
  end

  def test_aur_git_workflow_triggers_validation_and_main_only_push_guard
    workflow = YAML.safe_load(aur_git_workflow)
    triggers = workflow.fetch(true)
    expected_paths = %w[
      packaging/aur/runewarp-git/**
      packaging/systemd/**
      Cargo.toml
      Cargo.lock
      build.rs
      scripts/lib/runewarp/aur.rb
      scripts/publish-aur-package
      .github/workflows/aur-git.yml
    ]

    assert_equal("AUR runewarp-git", workflow["name"])
    assert_equal({ "contents" => "read" }, workflow["permissions"])
    assert_nil(workflow["env"], "workflow-level env must not expose credentials to PR jobs")
    assert_equal(expected_paths.sort, triggers.dig("pull_request", "paths").sort)
    assert_equal(["main"], triggers.dig("push", "branches"))
    assert_equal(expected_paths.sort, triggers.dig("push", "paths").sort)
    assert_equal([{ "cron" => "37 4 * * 0" }], triggers["schedule"])
    assert(triggers.key?("workflow_dispatch"), "aur-git workflow must allow workflow_dispatch")
    assert_equal(%w[allow_create], triggers.dig("workflow_dispatch", "inputs").keys)
    assert_equal("boolean", triggers.dig("workflow_dispatch", "inputs", "allow_create", "type"))
    assert_equal(false, triggers.dig("workflow_dispatch", "inputs", "allow_create", "default"))

    validate = aur_git_jobs.fetch("validate")
    assert_nil(validate["environment"], "PR validation must not attach to the release environment")
    assert_equal("ubuntu-26.04", validate["runs-on"])
    assert_equal(ARCH_CONTAINER_IMAGE, validate.dig("container", "image"))
    assert_equal({ "contents" => "read" }, validate["permissions"])
    validate_yaml = YAML.dump(validate)
    refute_includes(validate_yaml, "secrets.", "validate job must never receive secrets")
    refute_includes(validate_yaml, "secrets[", "validate job must never receive secrets")

    validate_steps = steps_named(validate)
    assert_equal(false, validate_steps.fetch("Check out the repository").dig("with", "persist-credentials"))
    assert_includes(validate_steps.fetch("Install Arch build and validation tools")["run"], "ruby-stdlib")
    validate_run = validate_steps.fetch("Validate AUR runewarp-git package")["run"]
    assert_includes(validate_run, "useradd -m builder")
    assert_includes(validate_run, "chown -R builder:builder \"$work_dir\"")
    assert_operator(
      validate_run.index('chown -R builder:builder "$work_dir"'),
      :<,
      validate_run.index("makepkg --printsrcinfo"),
      "work_dir must be chowned to builder before makepkg --printsrcinfo"
    )
    assert_includes(validate_run, "makepkg --printsrcinfo")
    assert_includes(validate_run, "diff -u")
    assert_includes(validate_run, "runuser -u builder -- namcap")
    assert_includes(validate_run, "file://$work_dir/source.git#branch=main")
    assert_includes(validate_run, "makepkg --noconfirm")
    assert_includes(validate_run, "pacman -U --noconfirm")
    assert_includes(validate_run, "/usr/bin/runewarp --version")
    assert_includes(validate_run, '[[ "$actual" != "runewarp "* || "$actual" == *$\'\n\'* ]]')
    assert_includes(validate_run, "pacman -Rns --noconfirm runewarp-git")
    assert_unit_checks(validate_run, units_dir: '"$PWD/packaging/systemd"')

    publish = aur_git_jobs.fetch("publish")
    assert_equal(["validate"], publish["needs"])
    assert_equal(
      "github.ref == 'refs/heads/main' && (github.event_name == 'push' || github.event_name == 'schedule' || github.event_name == 'workflow_dispatch')",
      publish["if"]
    )
    assert_equal("release", publish["environment"])
    assert_equal({ "group" => "publish-aur", "cancel-in-progress" => false }, publish["concurrency"])
    assert_equal({ "contents" => "read" }, publish["permissions"])
    assert_equal("ubuntu-26.04", publish["runs-on"])
    assert_equal(ARCH_CONTAINER_IMAGE, publish.dig("container", "image"))

    publish_steps = steps_named(publish)
    assert_includes(publish_steps.fetch("Install Arch publish tools")["run"], "openssh")
    assert_includes(publish_steps.fetch("Install Arch publish tools")["run"], "ruby-stdlib")
    publish_step = publish_steps.fetch("Publish AUR runewarp-git package")
    assert_equal("${{ secrets.AUR_SSH_PRIVATE_KEY }}", publish_step.dig("env", "AUR_SSH_PRIVATE_KEY"))
    assert_equal("${{ vars.AUR_ACCOUNT || 'dtcristo' }}", publish_step.dig("env", "AUR_ACCOUNT"))
    assert_includes(publish_step["run"], "./scripts/publish-aur-package")
    assert_includes(publish_step["run"], "--package runewarp-git")
    assert_includes(publish_step["run"], "presence_arg=--skip-if-absent")
    assert_equal("${{ github.event_name == 'workflow_dispatch' && inputs.allow_create && 'true' || 'false' }}", publish_step.dig("env", "AUR_ALLOW_CREATE"), "only a manual go-live dispatch may create the AUR package")
    assert_includes(publish_step["run"], %q{if [ "$AUR_ALLOW_CREATE" = true ]; then})
    assert_includes(publish_step["run"], %q{"$presence_arg"})
  end

  def test_workflows_keep_pinned_actions_with_inline_version_comments
    workflows = { "ci.yml" => ci_workflow, "images.yml" => images_workflow, "release.yml" => release_workflow, "publish.yml" => publish_workflow, "archives.yml" => archives_workflow, "archive-check.yml" => archive_check_workflow, "nix.yml" => nix_workflow, "prune-docker-tags.yml" => prune_docker_tags_workflow, "aur-git.yml" => aur_git_workflow }
    workflows.each do |name, workflow|
      workflow.lines.grep(/uses: [^.]/).each do |line|
        assert_match(/@\h{40} # v\d/, line, "#{name} must pin every action to a full SHA: #{line}")
      end
    end
    workflows.each do |name, workflow|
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
