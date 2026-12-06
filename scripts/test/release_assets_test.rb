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
    fields = lambda do
      parsed = {}
      ARGV.each_cons(2) do |flag, value|
        next unless %w[-f -F].include?(flag)

        key, raw = value.split("=", 2)
        parsed[key] = if flag == "-F" && raw == "true"
          true
        elsif flag == "-F" && raw == "false"
          false
        elsif flag == "-F" && raw.start_with?("@")
          File.read(raw.delete_prefix("@"))
        else
          raw
        end
      end
      parsed
    end

    case ARGV[0]
    when "attestation"
      fail_with.("attestation verification failed for #{ARGV[2]}") if state["attestation_fail"] || state["attestation_fail_file"] == File.basename(ARGV[2])
    when "api"
      method = option.("--method") || "GET"
      endpoint = ARGV.find { |arg| arg.start_with?("repos/", "https://") }
      case [method, endpoint]
      in ["GET", %r{\Arepos/[^/]+/[^/]+/git/ref/tags/(.+)\z}]
        tag_name = Regexp.last_match(1)
        remote_tag = state.dig("remote_tags", tag_name)
        fail_with.("HTTP 404: Not Found") unless remote_tag
        puts JSON.generate(
          "ref" => "refs/tags/#{tag_name}",
          "object" => {
            "sha" => remote_tag.fetch("ref_sha"),
            "type" => remote_tag.fetch("ref_type", "tag")
          }
        )
      in ["GET", %r{\Arepos/[^/]+/[^/]+/git/tags/([0-9a-f]+)\z}]
        tag_sha = Regexp.last_match(1)
        tag_object = state.dig("git_tags", tag_sha) || state.fetch("remote_tags", {}).values.find { |entry| entry["ref_sha"] == tag_sha }
        fail_with.("HTTP 404: Not Found") unless tag_object && tag_object.fetch("ref_type", "tag") == "tag"
        puts JSON.generate(
          "sha" => tag_sha,
          "tag" => tag_object.fetch("tag"),
          "object" => {
            "sha" => tag_object.fetch("commit_sha"),
            "type" => tag_object.fetch("object_type", "commit")
          },
          "verification" => tag_object.fetch(
            "verification",
            { "verified" => true, "reason" => "valid", "signature" => "-----BEGIN SSH SIGNATURE-----\nfake\n-----END SSH SIGNATURE-----\n" }
          )
        )
      in ["GET", %r{\Arepos/[^/]+/[^/]+/releases\?per_page=100\z}]
        fail_with.("HTTP 502: Bad Gateway") if state["list_fail"]
        state["list_calls"] = state.fetch("list_calls", 0) + 1
        hide_until = state["list_hide_until_call"]
        state["hidden_from_list_ids"] = [] if hide_until && state["list_calls"] >= hide_until
        save.()
        hidden_ids = Array(state["hidden_from_list_ids"])
        releases.each do |release|
          next if hidden_ids.include?(release["id"])

          puts JSON.generate(release)
        end
      in ["POST", %r{\Arepos/[^/]+/[^/]+/releases\z}]
        if state.fetch("create_fail_without_creating", 0).positive?
          state["create_fail_without_creating"] -= 1
          save.()
          fail_with.("HTTP 502: Bad Gateway")
        end
        params = fields.()
        created = {
          "id" => next_id.(),
          "tag_name" => params["tag_name"],
          "target_commitish" => params["target_commitish"],
          "draft" => params["draft"],
          "name" => params["name"],
          "body" => params["body"].to_s,
          "assets" => []
        }
        releases << created
        state["hidden_from_list_ids"] = Array(state["hidden_from_list_ids"]) | [created["id"]] if state["hide_created_from_list"]
        if state["create_drop_response"]
          state["create_drop_response"] = false
          save.()
          fail_with.("HTTP 502: Bad Gateway")
        end
        save.()
        puts JSON.generate(created)
      in ["GET", %r{\Arepos/[^/]+/[^/]+/releases/(\d+)\z}]
        release_id = Regexp.last_match(1).to_i
        get_failures = state.fetch("get_failures", 0)
        if get_failures.positive?
          state["get_failures"] = get_failures - 1
          save.()
          fail_with.("HTTP 404: Not Found")
        end
        release = find_release.(release_id)
        if state["move_tag_on_final_get"] && release["assets"].length == state.fetch("expected_asset_count", 8)
          move = state.delete("move_tag_on_final_get")
          state["git_tags"] ||= {}
          state.fetch("remote_tags", {}).each do |name, tag_obj|
            state["git_tags"][tag_obj["ref_sha"]] ||= tag_obj.dup
            moved_obj = tag_obj.merge("ref_sha" => move.fetch("ref_sha"), "commit_sha" => move.fetch("commit_sha"))
            state["git_tags"][moved_obj["ref_sha"]] = moved_obj
            state["remote_tags"][name] = moved_obj
          end
          save.()
        end
        puts JSON.generate(release)
      in ["PATCH", %r{/releases/(\d+)\z}]
        release = find_release.(Regexp.last_match(1).to_i)
        params = fields.()
        release["name"] = params["name"] if params.key?("name")
        release["body"] = params["body"] if params.key?("body")
        unless state["ignore_tag_patch"]
          release["tag_name"] = params["tag_name"] if params.key?("tag_name")
          release["target_commitish"] = params["target_commitish"] if params.key?("target_commitish")
        end
        save.()
        puts JSON.generate(release)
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
        if state["move_tag_on_upload"]
          move = state.delete("move_tag_on_upload")
          state["git_tags"] ||= {}
          state.fetch("remote_tags", {}).each do |name, tag_obj|
            state["git_tags"][tag_obj["ref_sha"]] ||= tag_obj.dup
            moved_obj = tag_obj.merge("ref_sha" => move.fetch("ref_sha"), "commit_sha" => move.fetch("commit_sha"))
            state["git_tags"][moved_obj["ref_sha"]] = moved_obj
            state["remote_tags"][name] = moved_obj
          end
        end
        if state["mutate_release_on_upload"]
          release.merge!(state["mutate_release_on_upload"])
          state["mutate_release_on_upload"] = nil
        end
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

  TAG_OBJECT_SHA = "abcdef1234567890abcdef1234567890abcdef12"
  MOVED_TAG_OBJECT_SHA = "9876543210fedcba9876543210fedcba98765432"
  OTHER_COMMIT = "fedcba0987654321fedcba0987654321fedcba09"

  def default_remote_tags
    {
      TAG => {
        "tag" => TAG,
        "ref_sha" => TAG_OBJECT_SHA,
        "ref_type" => "tag",
        "commit_sha" => COMMIT,
        "object_type" => "commit"
      }
    }
  end

  def write_state(state)
    merged = { "remote_tags" => default_remote_tags }.merge(state)
    File.write(@state_path, JSON.generate(merged))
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

  def release(id: 7, tag_name: TAG, target_commitish: COMMIT, draft: true, assets: [], body: "Old notes\n")
    { "id" => id, "tag_name" => tag_name, "target_commitish" => target_commitish, "draft" => draft, "name" => VERSION, "body" => body, "assets" => assets }
  end

  def stage(*args, extra_env: {})
    cli_args = args.empty? ? ["--assets-dir", @assets_dir] : args
    run_command(
      ruby_script("scripts", "stage-github-release"),
      *cli_args,
      env: {
        "PATH" => "#{@bin_dir}:#{ENV.fetch('PATH')}",
        "FAKE_GH_STATE" => @state_path,
        "FAKE_GH_LOG" => @log_path,
        "RELEASE_TAG" => TAG,
        "RELEASE_VERSION" => VERSION,
        "RELEASE_COMMIT" => COMMIT,
        "REPOSITORY" => REPOSITORY,
        "RELEASE_NOTES_PATH" => @notes,
        "RELEASE_ASSETS_RETRY_DELAY_SECONDS" => "0"
      }.merge(extra_env)
    )
  end

  def staged_release
    state.fetch("releases").find { |candidate| candidate["tag_name"] == TAG }
  end

  def test_an_absent_release_becomes_a_verified_draft_with_every_asset
    result = stage

    assert(result.success?, result.stderr)
    create = gh_calls.find { |call| call[0] == "api" && call.include?("POST") && call.include?("repos/#{REPOSITORY}/releases") }
    refute_nil(create, "expected draft creation through POST repos/#{REPOSITORY}/releases")
    assert_includes(create, "tag_name=#{TAG}")
    assert_includes(create, "target_commitish=#{COMMIT}")
    assert_includes(create, "draft=true")
    assert_equal(COMMIT, staged_release["target_commitish"])
    assert_equal("Release notes\n", staged_release["body"])
    assert(staged_release["draft"])
    assert_equal(ASSET_NAMES, staged_release["assets"].map { |entry| entry["name"] }.sort)
    assert_includes(result.stderr, "done: draft release #{TAG} holds every release asset")
  end

  def test_a_draft_absent_from_the_listing_right_after_creation_still_stages_by_id
    write_state("releases" => [], "hide_created_from_list" => true, "get_failures" => 2)
    result = stage

    assert(result.success?, result.stderr)
    assert_equal(1, state.fetch("releases").length)
    assert_equal(TAG, staged_release["tag_name"])
    assert_equal(COMMIT, staged_release["target_commitish"])
    assert(staged_release["draft"])
    assert_equal("Release notes\n", staged_release["body"])
    assert_equal(ASSET_NAMES, staged_release["assets"].map { |entry| entry["name"] }.sort)
    assert(gh_calls.any? { |call| call[0] == "api" && call.include?("repos/#{REPOSITORY}/releases/#{staged_release['id']}") })
  end

  def test_a_lost_create_response_adopts_the_created_draft_without_creating_a_duplicate
    write_state(
      "releases" => [],
      "create_drop_response" => true,
      "hide_created_from_list" => true,
      "list_hide_until_call" => 3
    )
    result = stage

    assert(result.success?, result.stderr)
    creates = gh_calls.select { |call| call[0] == "api" && call.include?("POST") && call.include?("repos/#{REPOSITORY}/releases") }
    assert_equal(1, creates.length, "must adopt the draft instead of creating a duplicate")
    assert_equal(1, state.fetch("releases").length)
    assert_equal("Release notes\n", staged_release["body"])
    assert_equal(ASSET_NAMES, staged_release["assets"].map { |entry| entry["name"] }.sort)
  end

  def test_a_lost_create_response_that_never_appears_in_listing_fails_without_creating_a_duplicate
    write_state(
      "releases" => [],
      "create_drop_response" => true,
      "hide_created_from_list" => true
    )
    result = stage

    refute(result.success?)
    creates = gh_calls.select { |call| call[0] == "api" && call.include?("POST") && call.include?("repos/#{REPOSITORY}/releases") }
    assert_equal(1, creates.length, "must never issue a second create when the first create outcome is ambiguous")
    assert_equal(1, state.fetch("releases").length)
    assert_includes(result.stderr, "rerun")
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
    assert_operator(
      gh_calls.index(attestation_calls.last),
      :<,
      gh_calls.index { |call| call[0] == "api" && call.include?("POST") && call.include?("repos/#{REPOSITORY}/releases") }
    )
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

  def test_a_tag_moved_to_another_commit_fails_before_create
    moved = default_remote_tags.merge(TAG => default_remote_tags[TAG].merge("commit_sha" => OTHER_COMMIT))
    write_state("releases" => [], "remote_tags" => moved)
    result = stage

    refute(result.success?)
    assert_includes(result.stderr, "refs/tags/#{TAG}")
    assert_includes(result.stderr, OTHER_COMMIT)
    assert_empty(mutating_calls)
    assert_empty(state.fetch("releases"))
  end

  def test_a_missing_remote_tag_fails_before_create
    write_state("releases" => [], "remote_tags" => {})
    result = stage

    refute(result.success?)
    assert_includes(result.stderr, "refs/tags/#{TAG}")
    assert_empty(mutating_calls)
    assert_empty(state.fetch("releases"))
  end

  def test_a_lightweight_or_unsigned_remote_tag_fails_before_create
    lightweight = default_remote_tags.merge(TAG => default_remote_tags[TAG].merge("ref_type" => "commit", "ref_sha" => COMMIT))
    unsigned = default_remote_tags.merge(
      TAG => default_remote_tags[TAG].merge("verification" => { "verified" => false, "reason" => "unsigned", "signature" => nil })
    )
    malformed = default_remote_tags.merge(
      TAG => default_remote_tags[TAG].merge("verification" => { "verified" => false, "reason" => "malformed_signature", "signature" => "-----BEGIN SSH SIGNATURE-----\nbad\n-----END SSH SIGNATURE-----\n" })
    )

    [lightweight, unsigned, malformed].each do |tags|
      write_state("releases" => [], "remote_tags" => tags)
      File.write(@log_path, "")
      result = stage

      refute(result.success?)
      assert_includes(result.stderr, "refs/tags/#{TAG}")
      assert_empty(mutating_calls)
      assert_empty(state.fetch("releases"))
    end
  end

  def test_a_tag_moved_mid_staging_fails_at_final_acceptance_before_writing_notes
    write_state("releases" => [], "move_tag_on_upload" => { "ref_sha" => MOVED_TAG_OBJECT_SHA, "commit_sha" => OTHER_COMMIT })
    result = stage

    refute(result.success?)
    assert_includes(result.stderr, "refs/tags/#{TAG}")
    assert_includes(result.stderr, OTHER_COMMIT)
    assert_equal("", staged_release["body"])
    refute(mutating_calls.any? { |call| call.include?("PATCH") })
  end

  def test_a_tag_moved_during_final_read_fails_before_writing_notes
    write_state("releases" => [], "move_tag_on_final_get" => { "ref_sha" => MOVED_TAG_OBJECT_SHA, "commit_sha" => OTHER_COMMIT })
    result = stage

    refute(result.success?)
    assert_includes(result.stderr, "refs/tags/#{TAG}")
    assert_includes(result.stderr, OTHER_COMMIT)
    assert_equal("", staged_release["body"])
    refute(mutating_calls.any? { |call| call.include?("PATCH") })
  end

  def test_an_unrelated_untagged_draft_on_the_same_commit_is_never_adopted
    unrelated = release(id: 29, tag_name: "untagged-deadbeef", body: "Keep these notes\n").merge("name" => "0.2.9")
    write_state("releases" => [unrelated])
    result = stage

    assert(result.success?, result.stderr)
    assert_equal(2, state.fetch("releases").length)
    preserved = state.fetch("releases").find { |entry| entry["id"] == 29 }
    assert_equal("untagged-deadbeef", preserved["tag_name"])
    assert_equal("Keep these notes\n", preserved["body"])
    assert_equal(TAG, staged_release["tag_name"])
    assert_equal("Release notes\n", staged_release["body"])
  end

  def test_invalid_retry_delay_fails_before_any_remote_writes
    result = stage(extra_env: { "RELEASE_ASSETS_RETRY_DELAY_SECONDS" => "-1" })

    refute(result.success?)
    assert_includes(result.stderr, "retry")
    assert_empty(gh_calls)
    assert_empty(state.fetch("releases"))
  end

  def test_an_existing_untagged_draft_is_patched_to_the_release_tag_and_staged
    untagged = release(id: 19, tag_name: "untagged-4a3b2c1d", body: "")
    write_state("releases" => [untagged])
    result = stage

    assert(result.success?, result.stderr)
    assert_equal(1, state.fetch("releases").length)
    assert_equal(19, staged_release["id"])
    assert_equal(TAG, staged_release["tag_name"])
    assert(staged_release["draft"])
    assert_equal("Release notes\n", staged_release["body"])
    assert_equal(ASSET_NAMES, staged_release["assets"].map { |entry| entry["name"] }.sort)
    rebind_patches = gh_calls.select { |call| call[0] == "api" && call.include?("PATCH") && call.include?("tag_name=#{TAG}") }
    assert_equal(1, rebind_patches.length)
  end

  def test_an_existing_untagged_draft_is_not_repaired_if_remote_tag_moved
    untagged = release(id: 19, tag_name: "untagged-4a3b2c1d", body: "")
    moved = default_remote_tags.merge(TAG => default_remote_tags[TAG].merge("commit_sha" => OTHER_COMMIT))
    write_state("releases" => [untagged], "remote_tags" => moved)
    result = stage

    refute(result.success?)
    assert_includes(result.stderr, "refs/tags/#{TAG}")
    assert_empty(mutating_calls)
    assert_equal("untagged-4a3b2c1d", state.fetch("releases").first["tag_name"])
  end

  def test_an_untagged_draft_that_stays_untagged_after_one_patch_fails
    untagged = release(id: 19, tag_name: "untagged-4a3b2c1d", body: "")
    write_state("releases" => [untagged], "ignore_tag_patch" => true)
    result = stage

    refute(result.success?)
    assert_includes(result.stderr, "untagged-4a3b2c1d")
    rebind_patches = gh_calls.select { |call| call[0] == "api" && call.include?("PATCH") && call.include?("tag_name=#{TAG}") }
    assert_equal(1, rebind_patches.length)
    assert_equal("", state.fetch("releases").first["body"])
  end

  def test_a_draft_bound_to_another_tag_or_published_mid_staging_fails_at_final_acceptance
    [{ "tag_name" => "v0.2.9" }, { "draft" => false }].each do |mutation|
      write_state("releases" => [], "mutate_release_on_upload" => mutation)
      File.write(@log_path, "")
      result = stage

      refute(result.success?, "expected failure for #{mutation}")
      refute(mutating_calls.any? { |call| call.include?("PATCH") }, "must not PATCH when #{mutation}")
      assert_equal("", state.fetch("releases").first["body"])
    end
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

  def test_upload_retries_read_the_draft_by_id_without_listing
    write_state("releases" => [], "hide_created_from_list" => true, "upload_failures" => { ASSET_NAMES.last => 2 })
    result = stage

    assert(result.success?, result.stderr)
    list_calls = gh_calls.select { |call| call[0] == "api" && call.include?("repos/#{REPOSITORY}/releases?per_page=100") }
    assert_equal(1, list_calls.length, "uploads and retries must read the draft by id, not list releases")
    id_calls = gh_calls.select { |call| call[0] == "api" && !call.include?("--method") && call.include?("repos/#{REPOSITORY}/releases/#{staged_release['id']}") }
    assert_operator(id_calls.length, :>=, 3)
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
