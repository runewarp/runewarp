# frozen_string_literal: true

require_relative "support/test_helper"
require_relative "support/image_fixtures"
require_relative "../lib/runewarp"
require "digest"
require "json"

class PublishReleaseTest < Minitest::Test
  REPOSITORY = "runewarp/runewarp"
  IMAGE_REPOSITORY = ImageFixtures::IMAGE_REPOSITORY
  TAG = "v0.3.0"
  VERSION = "0.3.0"
  COMMIT = ImageFixtures::RELEASE_COMMIT
  IMAGE_DIGEST = ImageFixtures.digest("candidate-index")
  IMAGE_REF = "#{IMAGE_REPOSITORY}@#{IMAGE_DIGEST}".freeze
  ARCHIVE_ASSETS = [
    "runewarp-0.3.0-1.aarch64.rpm",
    "runewarp-0.3.0-1.x86_64.rpm",
    "runewarp-0.3.0-aarch64-apple-darwin.tar.gz",
    "runewarp-0.3.0-aarch64-unknown-linux-gnu.tar.gz",
    "runewarp-0.3.0-x86_64-unknown-linux-gnu.tar.gz",
    "runewarp_0.3.0_amd64.deb",
    "runewarp_0.3.0_arm64.deb"
  ].freeze

  FAKE_GH = <<~'RUBY'
    #!/usr/bin/env ruby
    require "fileutils"
    require "json"

    state = JSON.parse(File.read(ENV.fetch("FAKE_GH_STATE")))
    File.open(ENV.fetch("FAKE_GH_LOG"), "a") { |log| log.puts(JSON.generate(ARGV)) }
    fail_with = ->(msg) { warn(msg); exit 1 }

    case ARGV[0]
    when "attestation"
      fail_with.("attestation failed for #{ARGV[2]}") if state["attestation_fail_file"] == File.basename(ARGV[2])
    when "release"
      case ARGV[1]
      when "download"
        dir = ARGV[ARGV.index("--dir") + 1]
        FileUtils.mkdir_p(dir)
        Dir.children(state.fetch("assets_dir")).each do |name|
          FileUtils.cp(File.join(state.fetch("assets_dir"), name), File.join(dir, name))
        end
      when "verify"
        fail_with.("immutable release verification failed") if state["release_verify_fail"]
      else
        fail_with.("unexpected gh release command: #{ARGV.join(' ')}")
      end
    when "api"
      endpoint = ARGV.find { |arg| arg.start_with?("repos/") }
      case endpoint
      when %r{\Arepos/[^/]+/[^/]+/releases/(\d+)\z}
        release = state.fetch("releases").find { |r| r["id"] == Regexp.last_match(1).to_i }
        fail_with.("HTTP 404: release not found") unless release
        puts JSON.generate(release)
      when %r{\Arepos/[^/]+/[^/]+/releases/tags/(.+)\z}
        tag = Regexp.last_match(1)
        release = state.fetch("releases").find { |r| r["tag_name"] == tag && !r["draft"] }
        fail_with.("HTTP 404: release not found") unless release
        puts JSON.generate(release)
      when %r{\Arepos/[^/]+/[^/]+/git/ref/tags/(.+)\z}
        tag = Regexp.last_match(1)
        remote_tag = state.dig("remote_tags", tag)
        fail_with.("HTTP 404: tag not found") unless remote_tag
        puts JSON.generate("ref" => "refs/tags/#{tag}", "object" => { "sha" => remote_tag["ref_sha"], "type" => "tag" })
      when %r{\Arepos/[^/]+/[^/]+/git/tags/([0-9a-f]+)\z}
        sha = Regexp.last_match(1)
        remote_tag = state.fetch("remote_tags", {}).values.find { |t| t["ref_sha"] == sha }
        fail_with.("HTTP 404: tag object not found") unless remote_tag
        puts JSON.generate(
          "sha" => sha,
          "tag" => remote_tag["tag"],
          "object" => { "sha" => remote_tag["commit_sha"], "type" => "commit" },
          "verification" => { "verified" => true, "reason" => "valid", "signature" => "-----BEGIN SSH SIGNATURE-----\nfake\n-----END SSH SIGNATURE-----\n" }
        )
      else
        fail_with.("unexpected gh api endpoint: #{endpoint}")
      end
    else
      fail_with.("unexpected gh command: #{ARGV.join(' ')}")
    end
  RUBY

  class FakeCosign
    def initialize(verified: true, tag: TAG)
      @verified = verified
      @tag = tag
    end

    def verified?(_image_ref, identity_pattern:)
      @verified && identity_pattern == Runewarp::ImageLineage.signing_identity_pattern(REPOSITORY, @tag)
    end
  end

  def setup
    @temp_dir = Dir.mktmpdir("publish-release-test")
    @bin_dir = File.join(@temp_dir, "bin")
    @assets_dir = File.join(@temp_dir, "assets")
    @state_path = File.join(@temp_dir, "gh-state.json")
    @log_path = File.join(@temp_dir, "gh.log")
    @output_path = File.join(@temp_dir, "github-output")
    FileUtils.mkdir_p(@bin_dir)
    FileUtils.mkdir_p(@assets_dir)
    File.write(File.join(@bin_dir, "gh"), FAKE_GH)
    File.chmod(0o755, File.join(@bin_dir, "gh"))
    @original_path = ENV.fetch("PATH")
    ENV["PATH"] = "#{@bin_dir}:#{@original_path}"
    ENV["FAKE_GH_STATE"] = @state_path
    ENV["FAKE_GH_LOG"] = @log_path
  end

  def teardown
    ENV["PATH"] = @original_path
    ENV.delete("FAKE_GH_STATE")
    ENV.delete("FAKE_GH_LOG")
    FileUtils.rm_rf(@temp_dir)
  end

  V040_TAG = "v0.4.0"
  V040_ARCHIVE_ASSETS = [
    "runewarp-0.4.0-1.aarch64.rpm",
    "runewarp-0.4.0-1.x86_64.rpm",
    "runewarp-0.4.0-aarch64-apple-darwin.tar.gz",
    "runewarp-0.4.0-aarch64-unknown-linux-gnu.tar.gz",
    "runewarp-0.4.0-aarch64-unknown-linux-musl.tar.gz",
    "runewarp-0.4.0-armv7-unknown-linux-gnueabihf.tar.gz",
    "runewarp-0.4.0-x86_64-unknown-linux-gnu.tar.gz",
    "runewarp-0.4.0-x86_64-unknown-linux-musl.tar.gz",
    "runewarp_0.4.0_amd64.deb",
    "runewarp_0.4.0_arm64.deb"
  ].freeze

  def build_release_assets!(include_image_record: true, extra_file: nil, corrupt_manifest: false, version: VERSION, archive_assets: ARCHIVE_ASSETS)
    FileUtils.rm_rf(@assets_dir)
    FileUtils.mkdir_p(@assets_dir)
    manifest_lines = []
    archive_assets.each do |name|
      path = File.join(@assets_dir, name)
      File.write(path, "bytes-for-#{name}")
      digest = Digest::SHA256.file(path).hexdigest
      digest = "0" * 64 if corrupt_manifest && name == archive_assets.first
      manifest_lines << "#{digest}  #{name}"
    end
    File.write(File.join(@assets_dir, "runewarp-#{version}-sha256sums.txt"), "#{manifest_lines.sort.join("\n")}\n")
    File.write(File.join(@assets_dir, "runewarp-#{version}-image.txt"), "#{IMAGE_REF}\n") if include_image_record
    File.write(File.join(@assets_dir, extra_file), "extra") if extra_file

    Dir.children(@assets_dir).sort.map.with_index(1) do |name, idx|
      {
        "id" => idx,
        "name" => name,
        "state" => "uploaded",
        "digest" => "sha256:#{Digest::SHA256.file(File.join(@assets_dir, name)).hexdigest}"
      }
    end
  end

  def write_state!(releases:, remote_tags: nil, attestation_fail_file: nil, release_verify_fail: false)
    remote_tags ||= { TAG => { "tag" => TAG, "ref_sha" => "a" * 40, "commit_sha" => COMMIT } }
    File.write(
      @state_path,
      JSON.generate(
        "assets_dir" => @assets_dir,
        "releases" => releases,
        "remote_tags" => remote_tags,
        "attestation_fail_file" => attestation_fail_file,
        "release_verify_fail" => release_verify_fail
      )
    )
  end

  def published_release(id: 500, tag: TAG, draft: false, prerelease: false, assets: nil)
    {
      "id" => id,
      "tag_name" => tag,
      "target_commitish" => COMMIT,
      "draft" => draft,
      "prerelease" => prerelease,
      "assets" => assets || build_release_assets!
    }
  end

  def outputs
    File.readlines(@output_path, chomp: true).to_h { |line| line.split("=", 2) }
  end

  def gh_calls
    return [] unless File.exist?(@log_path)

    File.readlines(@log_path, chomp: true).map { |line| JSON.parse(line) }
  end

  def test_parse_targets_accepts_valid_subset_and_rejects_unknown_or_empty
    assert_equal(%w[docker crates homebrew aur verify], Runewarp::PublishRelease.parse_targets("docker, crates, homebrew, aur, verify"))
    assert_equal(%w[docker crates homebrew aur npm verify], Runewarp::PublishRelease.parse_targets("docker, crates, homebrew, aur, npm, verify"))
    assert_equal(%w[homebrew], Runewarp::PublishRelease.parse_targets("homebrew"))
    assert_equal(%w[aur], Runewarp::PublishRelease.parse_targets("aur"))
    assert_equal(%w[npm], Runewarp::PublishRelease.parse_targets("npm"))
    assert_equal(%w[verify], Runewarp::PublishRelease.parse_targets("verify"))

    assert_raises(Runewarp::Error) { Runewarp::PublishRelease.parse_targets("") }
    assert_raises(Runewarp::Error) { Runewarp::PublishRelease.parse_targets("docker,unknown") }
    assert_raises(Runewarp::Error) { Runewarp::PublishRelease.parse_targets("docker,,verify") }
    assert_raises(Runewarp::Error) { Runewarp::PublishRelease.parse_targets("docker,docker") }
  end

  def test_release_published_event_verifies_all_checks_and_emits_outputs
    write_state!(releases: [published_release])

    Runewarp::PublishRelease.verify_release!(
      event_name: "release",
      repository: REPOSITORY,
      image_repository: IMAGE_REPOSITORY,
      release_id: "500",
      signer: FakeCosign.new,
      github_output: @output_path
    )

    assert_equal("true", outputs["should_publish"])
    assert_equal("false", outputs["dry_run"])
    assert_equal("500", outputs["release_id"])
    assert_equal(TAG, outputs["release_tag"])
    assert_equal(VERSION, outputs["release_version"])
    assert_equal(COMMIT, outputs["release_commit"])
    assert_equal(IMAGE_REF, outputs["image_ref"])
    assert_equal(IMAGE_DIGEST, outputs["image_digest"])
    assert_equal("true", outputs["run_docker"])
    assert_equal("true", outputs["run_crates"])
    assert_equal("true", outputs["run_homebrew"])
    assert_equal("true", outputs["run_aur"])
    assert_equal("false", outputs["run_npm"])
    assert_equal("true", outputs["run_verify"])
    assert(gh_calls.any? { |call| call == ["release", "verify", TAG, "--repo", REPOSITORY] })
    attestation_files = gh_calls.select { |call| call[0] == "attestation" }.map { |call| File.basename(call[2]) }.sort
    assert_equal(9, attestation_files.length)
    assert_includes(attestation_files, "runewarp-0.3.0-image.txt")
  end

  def test_release_event_skips_prereleases_and_non_stable_tags
    write_state!(releases: [published_release(id: 501, tag: "v0.3.0-rc.1", prerelease: true)])

    Runewarp::PublishRelease.verify_release!(
      event_name: "release",
      repository: REPOSITORY,
      image_repository: IMAGE_REPOSITORY,
      release_id: "501",
      signer: FakeCosign.new,
      github_output: @output_path
    )

    assert_equal("false", outputs["should_publish"])
    assert_equal("false", outputs["run_docker"])
    assert_equal("false", outputs["run_crates"])
    assert_equal("false", outputs["run_homebrew"])
    assert_equal("false", outputs["run_aur"])
    assert_equal("false", outputs["run_npm"])
    assert_equal("false", outputs["run_verify"])
  end

  def test_dispatch_without_docker_target_allows_legacy_release_without_image_record
    legacy_assets = build_release_assets!(include_image_record: false)
    write_state!(releases: [published_release(assets: legacy_assets)])

    Runewarp::PublishRelease.verify_release!(
      event_name: "workflow_dispatch",
      repository: REPOSITORY,
      image_repository: IMAGE_REPOSITORY,
      release_tag: TAG,
      targets: "homebrew,aur,verify",
      dry_run: true,
      signer: FakeCosign.new(verified: false),
      github_output: @output_path
    )

    assert_equal("true", outputs["should_publish"])
    assert_equal("true", outputs["dry_run"])
    assert_equal("false", outputs["run_docker"])
    assert_equal("false", outputs["run_crates"])
    assert_equal("true", outputs["run_homebrew"])
    assert_equal("true", outputs["run_aur"])
    assert_equal("false", outputs["run_npm"])
    assert_equal("true", outputs["run_verify"])
    assert_equal("", outputs["image_ref"])
  end

  def test_dispatch_npm_dry_run_for_v040_isolates_sibling_targets
    assets = build_release_assets!(version: "0.4.0", archive_assets: V040_ARCHIVE_ASSETS)
    write_state!(
      releases: [published_release(tag: V040_TAG, assets: assets)],
      remote_tags: { V040_TAG => { "tag" => V040_TAG, "ref_sha" => "a" * 40, "commit_sha" => COMMIT } }
    )

    Runewarp::PublishRelease.verify_release!(
      event_name: "workflow_dispatch",
      repository: REPOSITORY,
      image_repository: IMAGE_REPOSITORY,
      release_tag: V040_TAG,
      targets: "npm",
      dry_run: true,
      signer: FakeCosign.new(verified: false),
      github_output: @output_path
    )

    assert_equal("true", outputs["should_publish"])
    assert_equal("true", outputs["dry_run"])
    assert_equal("0.4.0", outputs["release_version"])
    assert_equal("false", outputs["run_docker"])
    assert_equal("false", outputs["run_crates"])
    assert_equal("false", outputs["run_homebrew"])
    assert_equal("false", outputs["run_aur"])
    assert_equal("true", outputs["run_npm"])
    assert_equal("false", outputs["run_verify"])
  end

  def test_dispatch_rejects_npm_for_pre_0_4_release_before_calling_gh
    write_state!(releases: [published_release])

    error = assert_raises(Runewarp::Error) do
      Runewarp::PublishRelease.verify_release!(
        event_name: "workflow_dispatch",
        repository: REPOSITORY,
        image_repository: IMAGE_REPOSITORY,
        release_tag: TAG,
        targets: "npm",
        dry_run: true,
        signer: FakeCosign.new,
        github_output: @output_path
      )
    end

    assert_includes(error.message, "0.4.0")
    assert_includes(error.message, TAG)
    assert_empty(gh_calls, "pre-0.4 npm request must fail before contacting GitHub")
    refute(File.exist?(@output_path))
  end

  def test_release_published_event_selects_npm_for_v040_and_skips_draft_and_prerelease
    assets = build_release_assets!(version: "0.4.0", archive_assets: V040_ARCHIVE_ASSETS)
    write_state!(
      releases: [published_release(id: 504, tag: V040_TAG, assets: assets)],
      remote_tags: { V040_TAG => { "tag" => V040_TAG, "ref_sha" => "a" * 40, "commit_sha" => COMMIT } }
    )

    Runewarp::PublishRelease.verify_release!(
      event_name: "release",
      repository: REPOSITORY,
      image_repository: IMAGE_REPOSITORY,
      release_id: "504",
      signer: FakeCosign.new(tag: V040_TAG),
      github_output: @output_path
    )

    assert_equal("true", outputs["should_publish"])
    assert_equal("false", outputs["dry_run"])
    assert_equal(V040_TAG, outputs["release_tag"])
    assert_equal("0.4.0", outputs["release_version"])
    assert_equal("true", outputs["run_docker"])
    assert_equal("true", outputs["run_crates"])
    assert_equal("true", outputs["run_homebrew"])
    assert_equal("true", outputs["run_aur"])
    assert_equal("true", outputs["run_npm"])
    assert_equal("true", outputs["run_verify"])

    [
      published_release(id: 505, tag: V040_TAG, draft: true, assets: assets),
      published_release(id: 506, tag: "v0.4.0-rc.1", prerelease: true, assets: assets),
      published_release(id: 507, tag: "0.4.0", assets: assets)
    ].each do |ineligible|
      FileUtils.rm_f(@output_path)
      write_state!(releases: [ineligible])
      Runewarp::PublishRelease.verify_release!(
        event_name: "release",
        repository: REPOSITORY,
        image_repository: IMAGE_REPOSITORY,
        release_id: ineligible["id"].to_s,
        signer: FakeCosign.new(tag: ineligible["tag_name"]),
        github_output: @output_path
      )
      assert_equal("false", outputs["should_publish"], ineligible["tag_name"])
      assert_equal("false", outputs["run_npm"], ineligible["tag_name"])
    end
  end

  def test_dispatch_allows_npm_with_dry_run_false_for_v040_and_isolates_sibling_targets
    assets = build_release_assets!(version: "0.4.0", archive_assets: V040_ARCHIVE_ASSETS)
    write_state!(
      releases: [published_release(tag: V040_TAG, assets: assets)],
      remote_tags: { V040_TAG => { "tag" => V040_TAG, "ref_sha" => "a" * 40, "commit_sha" => COMMIT } }
    )

    Runewarp::PublishRelease.verify_release!(
      event_name: "workflow_dispatch",
      repository: REPOSITORY,
      image_repository: IMAGE_REPOSITORY,
      release_tag: V040_TAG,
      targets: "npm",
      dry_run: false,
      signer: FakeCosign.new(verified: false, tag: V040_TAG),
      github_output: @output_path
    )

    assert_equal("true", outputs["should_publish"])
    assert_equal("false", outputs["dry_run"])
    assert_equal("0.4.0", outputs["release_version"])
    assert_equal("false", outputs["run_docker"])
    assert_equal("false", outputs["run_crates"])
    assert_equal("false", outputs["run_homebrew"])
    assert_equal("false", outputs["run_aur"])
    assert_equal("true", outputs["run_npm"])
    assert_equal("false", outputs["run_verify"])
  end

  def test_dispatch_rejects_live_npm_for_pre_0_4_release_before_calling_gh
    write_state!(releases: [published_release])

    error = assert_raises(Runewarp::Error) do
      Runewarp::PublishRelease.verify_release!(
        event_name: "workflow_dispatch",
        repository: REPOSITORY,
        image_repository: IMAGE_REPOSITORY,
        release_tag: TAG,
        targets: "npm",
        dry_run: false,
        signer: FakeCosign.new,
        github_output: @output_path
      )
    end

    assert_includes(error.message, "0.4.0")
    assert_includes(error.message, TAG)
    assert_empty(gh_calls, "pre-0.4 live npm request must fail before contacting GitHub")
    refute(File.exist?(@output_path))
  end

  def dispatch_verify_v040_release!(archive_assets)
    assets = build_release_assets!(version: "0.4.0", archive_assets: archive_assets)
    write_state!(
      releases: [published_release(tag: V040_TAG, assets: assets)],
      remote_tags: { V040_TAG => { "tag" => V040_TAG, "ref_sha" => "a" * 40, "commit_sha" => COMMIT } }
    )
    Runewarp::PublishRelease.verify_release!(
      event_name: "workflow_dispatch",
      repository: REPOSITORY,
      image_repository: IMAGE_REPOSITORY,
      release_tag: V040_TAG,
      targets: "verify",
      dry_run: true,
      signer: FakeCosign.new(verified: false),
      github_output: @output_path
    )
  end

  def test_dispatch_verifies_a_0_4_release_against_its_own_asset_set
    dispatch_verify_v040_release!(V040_ARCHIVE_ASSETS)

    assert_equal("true", outputs["should_publish"])
    assert_equal("0.4.0", outputs["release_version"])
    attestation_files = gh_calls.select { |call| call[0] == "attestation" }.map { |call| File.basename(call[2]) }
    assert_includes(attestation_files, "runewarp-0.4.0-aarch64-unknown-linux-musl.tar.gz")
    assert_includes(attestation_files, "runewarp-0.4.0-x86_64-unknown-linux-musl.tar.gz")
    assert_includes(attestation_files, "runewarp-0.4.0-armv7-unknown-linux-gnueabihf.tar.gz")
  end

  def test_dispatch_rejects_a_0_4_release_missing_a_musl_or_armv7_archive
    ["runewarp-0.4.0-aarch64-unknown-linux-musl.tar.gz", "runewarp-0.4.0-armv7-unknown-linux-gnueabihf.tar.gz"].each do |missing|
      error = assert_raises(Runewarp::Error) do
        dispatch_verify_v040_release!(V040_ARCHIVE_ASSETS - [missing])
      end

      assert_includes(error.message, "release #{V040_TAG} has unexpected asset set")
      assert_includes(error.message, "expected runewarp-0.4.0-1.aarch64.rpm, runewarp-0.4.0-1.x86_64.rpm, runewarp-0.4.0-aarch64-apple-darwin.tar.gz, runewarp-0.4.0-aarch64-unknown-linux-gnu.tar.gz, runewarp-0.4.0-aarch64-unknown-linux-musl.tar.gz, runewarp-0.4.0-armv7-unknown-linux-gnueabihf.tar.gz")
    end
  end

  def test_dispatch_rejects_a_pre_musl_release_with_an_extra_musl_archive
    assets = build_release_assets!(archive_assets: ARCHIVE_ASSETS + ["runewarp-0.3.0-x86_64-unknown-linux-musl.tar.gz"])
    write_state!(releases: [published_release(assets: assets)])

    error = assert_raises(Runewarp::Error) do
      Runewarp::PublishRelease.verify_release!(
        event_name: "workflow_dispatch", repository: REPOSITORY, image_repository: IMAGE_REPOSITORY,
        release_tag: TAG, targets: "verify", dry_run: true, signer: FakeCosign.new, github_output: @output_path
      )
    end

    assert_includes(error.message, "got runewarp-0.3.0-1.aarch64.rpm")
    assert_includes(error.message, "runewarp-0.3.0-x86_64-unknown-linux-musl.tar.gz")
  end

  def test_dispatch_with_docker_target_fails_when_image_record_is_missing
    legacy_assets = build_release_assets!(include_image_record: false)
    write_state!(releases: [published_release(assets: legacy_assets)])

    error = assert_raises(Runewarp::Error) do
      Runewarp::PublishRelease.verify_release!(
        event_name: "workflow_dispatch",
        repository: REPOSITORY,
        image_repository: IMAGE_REPOSITORY,
        release_tag: TAG,
        targets: "docker",
        dry_run: true,
        signer: FakeCosign.new,
        github_output: @output_path
      )
    end

    assert_includes(error.message, "unexpected asset set")
  end

  def test_verify_release_rejects_failed_asset_attestation_without_enabling_publish
    write_state!(releases: [published_release], attestation_fail_file: ARCHIVE_ASSETS.first)

    error = assert_raises(Runewarp::Error) do
      Runewarp::PublishRelease.verify_release!(
        event_name: "release",
        repository: REPOSITORY,
        image_repository: IMAGE_REPOSITORY,
        release_id: "500",
        signer: FakeCosign.new,
        github_output: @output_path
      )
    end

    assert_includes(error.message, "attestation failed")
    refute(File.exist?(@output_path), "failed gate must not write publish-enabling outputs")
  end

  def test_crates_only_dispatch_does_not_parse_image_record
    assets = build_release_assets!(include_image_record: true)
    File.write(File.join(@assets_dir, "runewarp-#{VERSION}-image.txt"), "malformed-not-a-digest\n")
    assets.find { |a| a["name"] == "runewarp-#{VERSION}-image.txt" }["digest"] =
      "sha256:#{Digest::SHA256.file(File.join(@assets_dir, "runewarp-#{VERSION}-image.txt")).hexdigest}"
    write_state!(releases: [published_release(assets: assets)])

    Runewarp::PublishRelease.verify_release!(
      event_name: "workflow_dispatch",
      repository: REPOSITORY,
      image_repository: IMAGE_REPOSITORY,
      release_tag: TAG,
      targets: "crates",
      dry_run: true,
      signer: FakeCosign.new(verified: false),
      github_output: @output_path
    )

    assert_equal("true", outputs["should_publish"])
    assert_equal("false", outputs["run_docker"])
    assert_equal("true", outputs["run_crates"])
    assert_equal("", outputs["image_ref"])
  end

  def test_verify_release_rejects_extra_assets_corrupt_manifest_failed_release_verify_and_bad_cosign
    write_state!(releases: [published_release(assets: build_release_assets!(extra_file: "sneaky.bin"))])
    assert_raises(Runewarp::Error) do
      Runewarp::PublishRelease.verify_release!(event_name: "release", repository: REPOSITORY, image_repository: IMAGE_REPOSITORY, release_id: "500", signer: FakeCosign.new, github_output: @output_path)
    end

    write_state!(releases: [published_release(assets: build_release_assets!(corrupt_manifest: true))])
    error = assert_raises(Runewarp::Error) do
      Runewarp::PublishRelease.verify_release!(event_name: "release", repository: REPOSITORY, image_repository: IMAGE_REPOSITORY, release_id: "500", signer: FakeCosign.new, github_output: @output_path)
    end
    assert_includes(error.message, "does not match manifest")

    write_state!(releases: [published_release], release_verify_fail: true)
    assert_raises(Runewarp::Error) do
      Runewarp::PublishRelease.verify_release!(event_name: "release", repository: REPOSITORY, image_repository: IMAGE_REPOSITORY, release_id: "500", signer: FakeCosign.new, github_output: @output_path)
    end

    write_state!(releases: [published_release])
    error = assert_raises(Runewarp::Error) do
      Runewarp::PublishRelease.verify_release!(event_name: "release", repository: REPOSITORY, image_repository: IMAGE_REPOSITORY, release_id: "500", signer: FakeCosign.new(verified: false), github_output: @output_path)
    end
    assert_includes(error.message, "has no signature that verifies for the release workflow identity")
  end
end
