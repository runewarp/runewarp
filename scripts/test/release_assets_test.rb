# frozen_string_literal: true

require_relative "support/test_helper"
require "digest"
require "json"

# Drives scripts/stage-github-release against a stateful fake `gh` that models the
# GitHub releases API: drafts, uploads, `starter` assets left by failed uploads,
# deletes, and attestation verification.
class ReleaseAssetsTest < Minitest::Test
  REPOSITORY = "runewarp/runewarp"
  TAG = "v0.3.0"
  VERSION = "0.3.0"
  COMMIT = "1234567890abcdef1234567890abcdef12345678"
  ASSET_NAMES = [
    "runewarp-0.3.0-1.aarch64.rpm",
    "runewarp-0.3.0-1.x86_64.rpm",
    "runewarp-0.3.0-aarch64-apple-darwin.tar.gz",
    "runewarp-0.3.0-aarch64-unknown-linux-gnu.tar.gz",
    "runewarp-0.3.0-sha256sums.txt",
    "runewarp-0.3.0-x86_64-unknown-linux-gnu.tar.gz",
    "runewarp_0.3.0_amd64.deb",
    "runewarp_0.3.0_arm64.deb"
  ].freeze
  UPLOAD_ATTEMPTS_TO_EXHAUST = 3

  FAKE_GH = <<~'RUBY'
    #!/usr/bin/env ruby
    require "digest"
    require "json"

    state_path = ENV.fetch("FAKE_GH_STATE")
    state = JSON.parse(File.read(state_path))
    File.open(ENV.fetch("FAKE_GH_LOG"), "a") { |log| log.puts(JSON.generate(ARGV)) }
    save = -> { File.write(state_path, JSON.generate(state)) }
    fail_with = ->(message) { warn(message); exit 1 }
    option = ->(flag) { ARGV[ARGV.index(flag) + 1] if ARGV.include?(flag) }
    releases = state.fetch("releases")
    find_release = ->(id) { releases.find { |release| release["id"] == id } || fail_with.("HTTP 404: release #{id}") }
    next_id = -> { state["next_id"] = state.fetch("next_id", 1000) + 1 }

    case ARGV[0]
    when "attestation"
      fail_with.("attestation verification failed for #{ARGV[2]}") if state["attestation_fail"] || state["attestation_fail_file"] == File.basename(ARGV[2])
    when "release"
      fail_with.("unexpected gh release #{ARGV[1]}") unless ARGV[1] == "create"
      releases << { "id" => next_id.(), "tag_name" => ARGV[2], "draft" => ARGV.include?("--draft"), "name" => option.("--title"), "body" => option.("--notes-file") ? File.read(option.("--notes-file")) : option.("--notes"), "assets" => [] }
      save.()
    when "api"
      method = option.("--method") || "GET"
      endpoint = ARGV.find { |arg| arg.start_with?("repos/", "https://") }
      case [method, endpoint]
      in ["GET", %r{\Arepos/[^/]+/[^/]+/releases\?per_page=100\z}]
        fail_with.("HTTP 502: Bad Gateway") if state["list_fail"]
        releases.each { |release| puts JSON.generate(release) }
      in ["PATCH", %r{/releases/(\d+)\z}]
        release = find_release.(Regexp.last_match(1).to_i)
        ARGV.each_cons(2) do |flag, value|
          release["name"] = value.delete_prefix("name=") if flag == "-f" && value.start_with?("name=")
          release["body"] = File.read(value.delete_prefix("body=@")) if flag == "-F" && value.start_with?("body=@")
        end
        save.()
      in ["DELETE", %r{/releases/assets/(\d+)\z}]
        asset_id = Regexp.last_match(1).to_i
        releases.each { |release| release["assets"].reject! { |asset| asset["id"] == asset_id } }
        save.()
      in ["POST", %r{\Ahttps://uploads\.github\.com/repos/[^/]+/[^/]+/releases/(\d+)/assets\?name=(.+)\z}]
        release = find_release.(Regexp.last_match(1).to_i)
        name = Regexp.last_match(2)
        fail_with.("HTTP 422: already_exists") if release["assets"].any? { |asset| asset["name"] == name }
        failures = state.fetch("upload_failures", {})
        if failures.fetch(name, 0).positive?
          failures[name] -= 1
          release["assets"] << { "id" => next_id.(), "name" => name, "state" => "starter", "size" => 0, "digest" => nil }
          save.()
          fail_with.("HTTP 502: Bad Gateway")
        end
        bytes = File.binread(option.("--input"))
        release["assets"] << { "id" => next_id.(), "name" => name, "state" => "uploaded", "size" => bytes.bytesize, "digest" => "sha256:#{Digest::SHA256.hexdigest(bytes)}" }
        save.()
      else
        fail_with.("unexpected gh api call: #{ARGV.join(' ')}")
      end
    else
      fail_with.("unexpected gh command: #{ARGV.join(' ')}")
    end
  RUBY

  def setup
    @temp_dir = Dir.mktmpdir("release-assets-test")
    @bin_dir = File.join(@temp_dir, "bin")
    @assets_dir = File.join(@temp_dir, "dist")
    FileUtils.mkdir_p([@bin_dir, @assets_dir])
    File.write(File.join(@bin_dir, "gh"), FAKE_GH)
    File.chmod(0o755, File.join(@bin_dir, "gh"))
    ASSET_NAMES.each { |name| File.write(File.join(@assets_dir, name), "bytes of #{name}\n") }
    @notes = File.join(@temp_dir, "notes.md")
    File.write(@notes, "Release notes\n")
    @state_path = File.join(@temp_dir, "gh-state.json")
    @log_path = File.join(@temp_dir, "gh-log.jsonl")
    File.write(@log_path, "")
    write_state("releases" => [])
  end

  def teardown
    FileUtils.rm_rf(@temp_dir)
  end

  def write_state(state)
    File.write(@state_path, JSON.generate(state))
  end

  def state
    JSON.parse(File.read(@state_path))
  end

  def gh_calls
    File.readlines(@log_path, chomp: true).map { |line| JSON.parse(line) }
  end

  def mutating_calls
    gh_calls.reject { |call| call[0] == "attestation" || (call[0] == "api" && !call.include?("--method")) }
  end

  def asset(name, id:, content: nil, state: "uploaded", digest: :auto)
    bytes = content || File.binread(File.join(@assets_dir, name))
    digest = "sha256:#{Digest::SHA256.hexdigest(bytes)}" if digest == :auto
    { "id" => id, "name" => name, "state" => state, "size" => state == "uploaded" ? bytes.bytesize : 0, "digest" => digest }
  end

  def release(id: 7, draft: true, assets: [], body: "Old notes\n")
    { "id" => id, "tag_name" => TAG, "draft" => draft, "name" => VERSION, "body" => body, "assets" => assets }
  end

  def stage(*args)
    run_command(
      ruby_script("scripts", "stage-github-release"),
      *(args.empty? ? ["--assets-dir", @assets_dir] : args),
      env: {
        "PATH" => "#{@bin_dir}:#{ENV.fetch('PATH')}",
        "FAKE_GH_STATE" => @state_path,
        "FAKE_GH_LOG" => @log_path,
        "RELEASE_TAG" => TAG,
        "RELEASE_VERSION" => VERSION,
        "RELEASE_COMMIT" => COMMIT,
        "REPOSITORY" => REPOSITORY,
        "RELEASE_NOTES_PATH" => @notes
      }
    )
  end

  def staged_release
    state.fetch("releases").find { |candidate| candidate["tag_name"] == TAG }
  end

  def test_an_absent_release_becomes_a_verified_draft_with_every_asset
    result = stage

    assert(result.success?, result.stderr)
    create = gh_calls.find { |call| call[0] == "release" }
    assert_equal(["release", "create", TAG, "--repo", REPOSITORY, "--draft", "--verify-tag", "--title", VERSION, "--notes", ""], create)
    assert_equal("Release notes\n", staged_release["body"])
    assert(staged_release["draft"])
    assert_equal(ASSET_NAMES, staged_release["assets"].map { |entry| entry["name"] }.sort)
    assert_includes(result.stderr, "done: draft release #{TAG} holds every release asset")
  end

  # The notes advertise the archives, so they land only once the draft holds them all.
  def test_notes_are_written_only_after_every_asset_is_verified_on_the_draft
    write_state("releases" => [release], "upload_failures" => { ASSET_NAMES.last => UPLOAD_ATTEMPTS_TO_EXHAUST })
    failed = stage
    refute(failed.success?)
    assert_equal("Old notes\n", staged_release["body"])

    write_state("releases" => [release])
    File.write(@log_path, "")
    assert(stage.success?)
    calls = mutating_calls
    last_upload = calls.rindex { |call| call.include?("POST") }
    notes = calls.index { |call| call.include?("PATCH") }
    assert_operator(last_upload, :<, notes)
  end

  def test_every_asset_attestation_is_verified_before_the_release_changes
    stage

    attestation_calls = gh_calls.select { |call| call[0] == "attestation" }
    assert_equal(ASSET_NAMES, attestation_calls.map { |call| File.basename(call[2]) }.sort)
    assert_includes(
      attestation_calls.first,
      "--signer-workflow"
    )
    first = attestation_calls.first
    assert_equal("#{REPOSITORY}/.github/workflows/release.yml", first[first.index("--signer-workflow") + 1])
    assert_equal("refs/tags/#{TAG}", first[first.index("--source-ref") + 1])
    assert_equal(COMMIT, first[first.index("--source-digest") + 1])
    assert_operator(gh_calls.index(attestation_calls.last), :<, gh_calls.index { |call| call[0] == "release" })
  end

  def test_an_unverified_attestation_stops_before_any_change
    write_state("releases" => [], "attestation_fail" => true)
    result = stage

    refute(result.success?)
    assert_includes(result.stderr, "attestation")
    assert_empty(mutating_calls)
    assert_empty(state.fetch("releases"))
  end

  def test_a_missing_package_fails_staging_before_any_change
    FileUtils.rm(File.join(@assets_dir, "runewarp_0.3.0_amd64.deb"))
    result = stage

    refute(result.success?)
    assert_includes(result.stderr, "runewarp_0.3.0_amd64.deb is missing")
    assert_empty(mutating_calls)
    assert_empty(state.fetch("releases"))
  end

  def test_an_unattested_package_stops_staging_before_any_change
    write_state("releases" => [], "attestation_fail_file" => "runewarp-0.3.0-1.x86_64.rpm")
    result = stage

    refute(result.success?)
    assert_includes(result.stderr, "runewarp-0.3.0-1.x86_64.rpm")
    assert_empty(mutating_calls)
    assert_empty(state.fetch("releases"))
  end

  def test_a_failed_release_lookup_is_an_error_not_an_absent_release
    write_state("releases" => [], "list_fail" => true)
    result = stage

    refute(result.success?)
    assert_includes(result.stderr, "failed to list releases")
    assert_empty(mutating_calls)
  end

  def test_a_draft_skips_identical_assets_and_uploads_missing_ones
    existing = asset(ASSET_NAMES.first, id: 11)
    write_state("releases" => [release(assets: [existing])])
    result = stage

    assert(result.success?, result.stderr)
    uploads = mutating_calls.select { |call| call.include?("POST") }.map { |call| call.find { |arg| arg.start_with?("https://") }[/name=(.+)\z/, 1] }
    assert_equal(ASSET_NAMES.drop(1), uploads.sort)
    assert_includes(result.stderr, "skipped: #{ASSET_NAMES.first} is already on the draft")
    assert_equal(11, staged_release["assets"].find { |entry| entry["name"] == ASSET_NAMES.first }["id"])
    assert_equal("Release notes\n", staged_release["body"])
  end

  def test_a_mismatched_asset_fails_and_is_never_overwritten
    stale = asset(ASSET_NAMES.first, id: 11, content: "other bytes\n")
    write_state("releases" => [release(assets: [stale])])
    result = stage

    refute(result.success?)
    assert_includes(result.stderr, "#{ASSET_NAMES.first} on release #{TAG} has")
    refute(mutating_calls.any? { |call| call.include?("DELETE") })
    assert_equal(stale["digest"], staged_release["assets"].find { |entry| entry["name"] == ASSET_NAMES.first }["digest"])
  end

  def test_a_starter_asset_on_the_draft_is_deleted_and_uploaded_again
    starter = asset(ASSET_NAMES.first, id: 11, state: "starter", digest: nil)
    write_state("releases" => [release(assets: [starter])])
    result = stage

    assert(result.success?, result.stderr)
    assert(mutating_calls.any? { |call| call.include?("DELETE") && call.any? { |arg| arg.end_with?("/releases/assets/11") } })
    uploaded = staged_release["assets"].find { |entry| entry["name"] == ASSET_NAMES.first }
    assert_equal("uploaded", uploaded["state"])
  end

  def test_only_an_empty_starter_asset_is_ever_deleted
    partial = asset(ASSET_NAMES.first, id: 11, state: "starter", digest: nil).merge("size" => 512)
    other = asset(ASSET_NAMES.last, id: 12, state: "open", digest: nil)
    [partial, other].each do |remote|
      write_state("releases" => [release(assets: [remote])])
      File.write(@log_path, "")
      result = stage

      refute(result.success?)
      assert_includes(result.stderr, "#{remote['name']} on release #{TAG} is #{remote['state']} with #{remote['size']} bytes")
      refute(mutating_calls.any? { |call| call.include?("DELETE") })
      assert(staged_release["assets"].any? { |entry| entry["id"] == remote["id"] }, "#{remote[%q(name)]} must survive")
    end
  end

  def test_a_failed_upload_leaving_a_starter_asset_is_cleaned_up_and_retried
    write_state("releases" => [release], "upload_failures" => { ASSET_NAMES.last => 1 })
    result = stage

    assert(result.success?, result.stderr)
    assert_includes(result.stderr, "removing the empty starter asset #{ASSET_NAMES.last}")
    assert_equal(ASSET_NAMES, staged_release["assets"].map { |entry| entry["name"] }.sort)
    assert(staged_release["assets"].all? { |entry| entry["state"] == "uploaded" })
  end

  def test_a_published_complete_release_only_gets_its_notes_refreshed
    assets = ASSET_NAMES.each_with_index.map { |name, index| asset(name, id: 20 + index) }
    write_state("releases" => [release(draft: false, assets: assets)])
    result = stage

    assert(result.success?, result.stderr)
    assert_equal(["PATCH"], mutating_calls.map { |call| call[call.index("--method") + 1] })
    assert_equal("Release notes\n", staged_release["body"])
    refute(staged_release["draft"])
  end

  def test_a_published_incomplete_release_fails
    write_state("releases" => [release(draft: false, assets: [asset(ASSET_NAMES.first, id: 20)])])
    result = stage

    refute(result.success?)
    assert_includes(result.stderr, "published release #{TAG} is missing")
    assert_includes(result.stderr, ASSET_NAMES.last)
    assert_empty(mutating_calls)
  end

  def test_notes_only_refreshes_a_published_pre_archive_release
    write_state("releases" => [release(draft: false)])
    result = stage("--notes-only")

    assert(result.success?, result.stderr)
    assert_equal(["PATCH"], mutating_calls.map { |call| call[call.index("--method") + 1] })
    assert_equal("Release notes\n", staged_release["body"])
    refute(gh_calls.any? { |call| call[0] == "attestation" })
  end

  def test_notes_only_never_creates_a_release
    result = stage("--notes-only")

    refute(result.success?)
    assert_includes(result.stderr, "release #{TAG} does not exist")
    assert_empty(mutating_calls)
  end

  def test_stage_requires_exactly_one_mode
    result = stage("--notes-only", "--assets-dir", @assets_dir)

    refute(result.success?)
    assert_includes(result.stderr, "usage: stage-github-release")
  end
end
