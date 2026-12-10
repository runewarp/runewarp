# frozen_string_literal: true

require "stringio"
require "time"
require_relative "support/test_helper"
require_relative "../lib/runewarp"

class DockerPruneTest < Minitest::Test
  NOW = Time.utc(2026, 12, 6, 12, 0, 0)
  OLD_PUSH = "2026-09-01T00:00:00Z"     # > 90 days before NOW
  BOUNDARY_PUSH = "2026-09-07T12:00:00Z" # exactly 90 days before NOW (kept)
  RECENT_PUSH = "2026-11-20T00:00:00Z"   # < 90 days before NOW (kept)

  def digest(ch)
    "sha256:#{ch * 64}"
  end

  def make_tag(name:, index_digest:, pushed_at:, platform_digests: [])
    {
      "name" => name,
      "digest" => index_digest,
      "tag_last_pushed" => pushed_at,
      "images" => platform_digests.map do |os, arch, d|
        { "os" => os, "architecture" => arch, "digest" => d }
      end
    }
  end

  class FakeDockerHub
    attr_reader :deleted_tags, :auth_calls, :list_calls

    def initialize(tags:, manifest_digests: {}, on_list: nil, on_delete: nil, on_manifest_digests: nil)
      @tags = tags
      @manifest_digests = manifest_digests
      @on_list = on_list
      @on_delete = on_delete
      @on_manifest_digests = on_manifest_digests
      @deleted_tags = []
      @auth_calls = []
      @list_calls = 0
    end

    def authenticated?
      !@auth_calls.empty?
    end

    def list_tags
      @list_calls += 1
      @on_list.call(self) if @on_list
      @tags.map { |tag| Marshal.load(Marshal.dump(tag)) }
    end

    def authenticate(username:, token:)
      @auth_calls << { username: username, token: token }
      "fake-jwt"
    end

    def delete_tag(tag_name, auth_token:)
      raise "missing auth token" if auth_token.nil? || auth_token.empty?

      @deleted_tags << tag_name
      @tags.reject! { |tag| tag["name"] == tag_name }
      @on_delete.call(tag_name) if @on_delete
      true
    end

    def manifest_digests(index_digest)
      @on_manifest_digests.call(index_digest, self) if @on_manifest_digests
      value = @manifest_digests.fetch(index_digest, [])
      value.respond_to?(:call) ? value.call : value
    end
  end

  class FakeGitHubReleases
    def initialize(releases: [], assets: {}, on_download_asset: nil)
      @releases = releases
      @assets = assets
      @on_download_asset = on_download_asset
    end

    def list_releases
      Marshal.load(Marshal.dump(@releases))
    end

    def download_asset(asset)
      @on_download_asset.call(asset) if @on_download_asset
      @assets.fetch(asset.fetch("url"))
    end
  end

  def test_report_only_selects_only_old_unprotected_commit_tags_and_never_deletes
    main_idx = digest("1")
    main_amd64 = digest("2")
    main_arm64 = digest("3")

    v030_idx = digest("4")
    v030_amd64 = digest("5")
    v030_arm64 = digest("6")
    minor_idx = "sha256:#{'4' * 63}1"
    major_idx = "sha256:#{'4' * 63}2"
    latest_idx = "sha256:#{'4' * 63}3"

    recorded_idx = digest("7")
    recorded_amd64 = digest("8")
    recorded_arm64 = digest("9")

    draft_idx = digest("a")
    draft_amd64 = digest("b")

    untagged_idx = digest("c")
    untagged_arm64 = digest("d")

    old_idx = digest("e")
    old_amd64 = digest("f")
    old_arm64 = digest("0")

    tags = [
      # Protected non-commit tags (each alias has a distinct digest so every alias rule is tested)
      make_tag(name: "main", index_digest: main_idx, pushed_at: OLD_PUSH, platform_digests: [["linux", "amd64", main_amd64], ["linux", "arm64", main_arm64]]),
      make_tag(name: "0.3.0", index_digest: v030_idx, pushed_at: OLD_PUSH, platform_digests: [["linux", "amd64", v030_amd64], ["linux", "arm64", v030_arm64]]),
      make_tag(name: "0.3", index_digest: minor_idx, pushed_at: OLD_PUSH),
      make_tag(name: "0", index_digest: major_idx, pushed_at: OLD_PUSH),
      make_tag(name: "latest", index_digest: latest_idx, pushed_at: OLD_PUSH),

      # Old signature tag whose subject (abcdef012345's index) is unprotected (eligible to prune)
      make_tag(name: "sha256-#{'e' * 64}.sig", index_digest: digest("1"), pushed_at: OLD_PUSH),

      # Commit tags protected by :main (merged + per-arch wrapping platform manifest)
      make_tag(name: "111111111111", index_digest: main_idx, pushed_at: OLD_PUSH, platform_digests: [["linux", "amd64", main_amd64], ["linux", "arm64", main_arm64]]),
      make_tag(name: "111111111111-amd64", index_digest: "sha256:#{'1' * 63}a", pushed_at: OLD_PUSH, platform_digests: [["linux", "amd64", main_amd64]]),
      make_tag(name: "111111111111-arm64", index_digest: main_arm64, pushed_at: OLD_PUSH),

      # Commit tags protected by legacy release v0.3.0 / version tags 0.3.0, 0.3, 0, latest
      make_tag(name: "222222222222", index_digest: v030_idx, pushed_at: OLD_PUSH, platform_digests: [["linux", "amd64", v030_amd64], ["linux", "arm64", v030_arm64]]),
      make_tag(name: "222222222222-arm64", index_digest: "sha256:#{'2' * 63}b", pushed_at: OLD_PUSH, platform_digests: [["linux", "arm64", v030_arm64]]),
      make_tag(name: "22222222222a", index_digest: minor_idx, pushed_at: OLD_PUSH),
      make_tag(name: "22222222222b", index_digest: major_idx, pushed_at: OLD_PUSH),
      make_tag(name: "22222222222c", index_digest: latest_idx, pushed_at: OLD_PUSH),

      # Commit tag protected by published release image record (no version tag on Hub)
      make_tag(name: "333333333333", index_digest: recorded_idx, pushed_at: OLD_PUSH, platform_digests: [["linux", "amd64", recorded_amd64], ["linux", "arm64", recorded_arm64]]),
      make_tag(name: "333333333333-amd64", index_digest: "sha256:#{'3' * 63}a", pushed_at: OLD_PUSH, platform_digests: [["linux", "amd64", recorded_amd64]]),

      # Commit tag protected by live draft release candidate
      make_tag(name: "444444444444", index_digest: draft_idx, pushed_at: OLD_PUSH, platform_digests: [["linux", "amd64", draft_amd64]]),
      make_tag(name: "444444444444-amd64", index_digest: "sha256:#{'4' * 63}a", pushed_at: OLD_PUSH, platform_digests: [["linux", "amd64", draft_amd64]]),

      # Per-arch commit tag whose parent index is untagged on Docker Hub (resolved via manifest_digests)
      make_tag(name: "555555555555-arm64", index_digest: "sha256:#{'5' * 63}b", pushed_at: OLD_PUSH, platform_digests: [["linux", "arm64", untagged_arm64]]),

      # Recent and exact-boundary commit tags (kept by age)
      make_tag(name: "666666666666", index_digest: "sha256:#{'6' * 63}0", pushed_at: RECENT_PUSH),
      make_tag(name: "777777777777", index_digest: "sha256:#{'7' * 63}0", pushed_at: BOUNDARY_PUSH),

      # Old, unprotected commit tags (eligible to prune)
      make_tag(name: "abcdef012345", index_digest: old_idx, pushed_at: OLD_PUSH, platform_digests: [["linux", "amd64", old_amd64], ["linux", "arm64", old_arm64]]),
      make_tag(name: "abcdef012345-amd64", index_digest: "sha256:#{'e' * 63}a", pushed_at: OLD_PUSH, platform_digests: [["linux", "amd64", old_amd64]]),
      make_tag(name: "abcdef012345-arm64", index_digest: "sha256:#{'e' * 63}b", pushed_at: OLD_PUSH, platform_digests: [["linux", "arm64", old_arm64]])
    ]

    releases = [
      { "id" => 1, "tag_name" => "v0.3.0", "draft" => false, "prerelease" => false, "assets" => [] },
      {
        "id" => 2,
        "tag_name" => "v0.4.0",
        "draft" => false,
        "prerelease" => false,
        "assets" => [{ "name" => "runewarp-0.4.0-image.txt", "url" => "https://api.github.com/assets/2" }]
      },
      {
        "id" => 3,
        "tag_name" => "v0.5.0",
        "draft" => true,
        "prerelease" => false,
        "assets" => [{ "name" => "runewarp-0.5.0-image.txt", "url" => "https://api.github.com/assets/3" }]
      },
      {
        "id" => 4,
        "tag_name" => "v0.4.1",
        "draft" => false,
        "prerelease" => false,
        "assets" => [{ "name" => "runewarp-0.4.1-image.txt", "url" => "https://api.github.com/assets/4" }]
      }
    ]
    assets = {
      "https://api.github.com/assets/2" => "docker.io/runewarp/runewarp@#{recorded_idx}\n",
      "https://api.github.com/assets/3" => "docker.io/runewarp/runewarp@#{draft_idx}\n",
      "https://api.github.com/assets/4" => "docker.io/runewarp/runewarp@#{untagged_idx}\n"
    }

    docker_hub = FakeDockerHub.new(tags: tags, manifest_digests: { untagged_idx => [untagged_arm64] })
    github_releases = FakeGitHubReleases.new(releases: releases, assets: assets)
    out = StringIO.new

    result = Runewarp::DockerPrune.run!(
      image_repository: "docker.io/runewarp/runewarp",
      docker_hub: docker_hub,
      github_releases: github_releases,
      now: NOW,
      delete: false,
      output: out
    )

    assert_equal(%W[abcdef012345 abcdef012345-amd64 abcdef012345-arm64 sha256-#{'e' * 64}.sig], result[:pruned].map { |entry| entry[:tag] }.sort)
    assert_empty(docker_hub.deleted_tags)
    assert_empty(docker_hub.auth_calls)

    kept_by_tag = result[:kept].to_h { |entry| [entry[:tag], entry[:reason]] }
    assert_includes(kept_by_tag.fetch("111111111111"), ":main")
    assert_includes(kept_by_tag.fetch("111111111111-amd64"), ":main")
    assert_includes(kept_by_tag.fetch("111111111111-arm64"), ":main")
    assert_includes(kept_by_tag.fetch("222222222222"), "0.3.0")
    assert_includes(kept_by_tag.fetch("222222222222-arm64"), "0.3.0")
    assert_includes(kept_by_tag.fetch("22222222222a"), "version tag :0.3")
    assert_includes(kept_by_tag.fetch("22222222222b"), "version tag :0")
    assert_includes(kept_by_tag.fetch("22222222222c"), "version tag :latest")
    assert_includes(kept_by_tag.fetch("333333333333"), "v0.4.0")
    assert_includes(kept_by_tag.fetch("333333333333-amd64"), "v0.4.0")
    assert_includes(kept_by_tag.fetch("444444444444"), "draft")
    assert_includes(kept_by_tag.fetch("444444444444-amd64"), "draft")
    assert_includes(kept_by_tag.fetch("555555555555-arm64"), "v0.4.1")
    assert_includes(kept_by_tag.fetch("666666666666"), "90-day")
    assert_includes(kept_by_tag.fetch("777777777777"), "90-day")

    assert_includes(out.string, "Kept commit and signature tags")
    assert_includes(out.string, "Would prune commit and signature tags")
    assert_includes(out.string, "abcdef012345")
  end

  def test_delete_mode_fails_clearly_when_token_or_username_is_missing
    docker_hub = FakeDockerHub.new(tags: [])
    github_releases = FakeGitHubReleases.new(releases: [])

    missing_token = assert_raises(Runewarp::Error) do
      Runewarp::DockerPrune.run!(
        image_repository: "docker.io/runewarp/runewarp",
        docker_hub: docker_hub,
        github_releases: github_releases,
        now: NOW,
        delete: true,
        docker_username: "runewarpbot",
        docker_token: "",
        output: StringIO.new
      )
    end
    assert_includes(missing_token.message, "DOCKER_TOKEN")
    assert_equal(0, docker_hub.list_calls)

    missing_user = assert_raises(Runewarp::Error) do
      Runewarp::DockerPrune.run!(
        image_repository: "docker.io/runewarp/runewarp",
        docker_hub: docker_hub,
        github_releases: github_releases,
        now: NOW,
        delete: true,
        docker_username: nil,
        docker_token: "dckr_pat_example",
        output: StringIO.new
      )
    end
    assert_includes(missing_user.message, "DOCKER_USERNAME")
  end

  def test_delete_mode_rechecks_protection_fresh_before_each_delete
    first_digest = digest("a")
    second_digest = digest("b")
    third_digest = digest("c")

    tags = [
      make_tag(name: "aaaaaaaaaaaa", index_digest: first_digest, pushed_at: OLD_PUSH, platform_digests: [["linux", "amd64", "sha256:#{'a' * 63}1"]]),
      make_tag(name: "bbbbbbbbbbbb", index_digest: second_digest, pushed_at: OLD_PUSH, platform_digests: [["linux", "amd64", "sha256:#{'b' * 63}1"]]),
      make_tag(name: "cccccccccccc", index_digest: third_digest, pushed_at: OLD_PUSH, platform_digests: [["linux", "amd64", "sha256:#{'c' * 63}1"]])
    ]
    releases = []
    assets = {}

    # When the first eligible tag is deleted, simulate concurrent protection
    # arriving for the remaining two tags before their own delete rechecks.
    docker_hub = FakeDockerHub.new(
      tags: tags,
      on_delete: lambda do |deleted_tag|
        next unless deleted_tag == "aaaaaaaaaaaa"

        releases << {
          "id" => 99,
          "tag_name" => "v0.5.0",
          "draft" => true,
          "prerelease" => false,
          "assets" => [{ "name" => "runewarp-0.5.0-image.txt", "url" => "https://api.github.com/assets/99" }]
        }
        assets["https://api.github.com/assets/99"] = "docker.io/runewarp/runewarp@#{second_digest}\n"
        tags << make_tag(name: "0.4.0", index_digest: third_digest, pushed_at: RECENT_PUSH)
      end
    )
    github_releases = FakeGitHubReleases.new(releases: releases, assets: assets)
    out = StringIO.new

    result = Runewarp::DockerPrune.run!(
      image_repository: "docker.io/runewarp/runewarp",
      docker_hub: docker_hub,
      github_releases: github_releases,
      now: NOW,
      delete: true,
      docker_username: "runewarpbot",
      docker_token: "dckr_pat_example",
      output: out
    )

    assert_equal(["aaaaaaaaaaaa"], docker_hub.deleted_tags)
    assert_equal(["aaaaaaaaaaaa"], result[:pruned].map { |entry| entry[:tag] })
    kept_by_tag = result[:kept].to_h { |entry| [entry[:tag], entry[:reason]] }
    assert_includes(kept_by_tag.fetch("bbbbbbbbbbbb"), "draft release v0.5.0")
    assert_includes(kept_by_tag.fetch("cccccccccccc"), "version tag :0.4.0")
    assert_equal(1, docker_hub.auth_calls.length)
    assert_includes(out.string, "==> Pruned commit and signature tags (1)")
    assert_includes(out.string, "aaaaaaaaaaaa")
  end

  def test_delete_mode_sees_main_moving_during_release_refresh
    target_digest = digest("a")
    recorded_idx = digest("2")
    tags = [
      make_tag(name: "main", index_digest: digest("1"), pushed_at: RECENT_PUSH, platform_digests: [["linux", "amd64", "sha256:#{'1' * 63}1"]]),
      make_tag(name: "aaaaaaaaaaaa", index_digest: target_digest, pushed_at: OLD_PUSH, platform_digests: [["linux", "amd64", "sha256:#{'a' * 63}1"]])
    ]
    releases = [
      {
        "id" => 10,
        "tag_name" => "v0.4.0",
        "draft" => false,
        "prerelease" => false,
        "assets" => [{ "name" => "runewarp-0.4.0-image.txt", "url" => "https://api.github.com/assets/10" }]
      }
    ]
    assets = {
      "https://api.github.com/assets/10" => "docker.io/runewarp/runewarp@#{recorded_idx}\n"
    }

    docker_hub = FakeDockerHub.new(tags: tags, manifest_digests: { recorded_idx => ["sha256:#{'2' * 63}1"] })
    # During the delete-phase release asset download (after authentication),
    # simulate :main moving to target_digest.
    github_releases = FakeGitHubReleases.new(
      releases: releases,
      assets: assets,
      on_download_asset: lambda do |_asset|
        if docker_hub.authenticated?
          tags.find { |tag| tag["name"] == "main" }["digest"] = target_digest
        end
      end
    )

    result = Runewarp::DockerPrune.run!(
      image_repository: "docker.io/runewarp/runewarp",
      docker_hub: docker_hub,
      github_releases: github_releases,
      now: NOW,
      delete: true,
      docker_username: "runewarpbot",
      docker_token: "dckr_pat_example",
      output: StringIO.new
    )

    assert_empty(docker_hub.deleted_tags)
    assert_empty(result[:pruned])
    kept_by_tag = result[:kept].to_h { |entry| [entry[:tag], entry[:reason]] }
    assert_includes(kept_by_tag.fetch("aaaaaaaaaaaa"), ":main")
  end

  def test_delete_mode_skips_when_main_moves_during_registry_manifest_fallback
    target_digest = digest("a")
    recorded_idx = digest("2")
    tags = [
      make_tag(name: "main", index_digest: digest("1"), pushed_at: RECENT_PUSH, platform_digests: [["linux", "amd64", "sha256:#{'1' * 63}1"]]),
      make_tag(name: "aaaaaaaaaaaa", index_digest: target_digest, pushed_at: OLD_PUSH, platform_digests: [["linux", "amd64", "sha256:#{'a' * 63}1"]])
    ]
    releases = [
      {
        "id" => 11,
        "tag_name" => "v0.4.0",
        "draft" => false,
        "prerelease" => false,
        "assets" => [{ "name" => "runewarp-0.4.0-image.txt", "url" => "https://api.github.com/assets/11" }]
      }
    ]
    assets = {
      "https://api.github.com/assets/11" => "docker.io/runewarp/runewarp@#{recorded_idx}\n"
    }

    moved = false
    docker_hub = FakeDockerHub.new(
      tags: tags,
      manifest_digests: { recorded_idx => ["sha256:#{'2' * 63}1"] },
      on_manifest_digests: lambda do |digest_arg, hub|
        if hub.authenticated? && !moved && digest_arg == recorded_idx
          moved = true
          tags.find { |tag| tag["name"] == "main" }["digest"] = target_digest
        end
      end
    )
    github_releases = FakeGitHubReleases.new(releases: releases, assets: assets)

    result = Runewarp::DockerPrune.run!(
      image_repository: "docker.io/runewarp/runewarp",
      docker_hub: docker_hub,
      github_releases: github_releases,
      now: NOW,
      delete: true,
      docker_username: "runewarpbot",
      docker_token: "dckr_pat_example",
      output: StringIO.new
    )

    assert_empty(docker_hub.deleted_tags)
    assert_empty(result[:pruned])
    kept_by_tag = result[:kept].to_h { |entry| [entry[:tag], entry[:reason]] }
    assert_includes(kept_by_tag.fetch("aaaaaaaaaaaa"), "changed during recheck")
  end

  def test_delete_mode_skips_when_draft_appears_during_hub_refresh
    target_digest = digest("a")
    tags = [
      make_tag(name: "main", index_digest: digest("1"), pushed_at: RECENT_PUSH, platform_digests: [["linux", "amd64", "sha256:#{'1' * 63}1"]]),
      make_tag(name: "aaaaaaaaaaaa", index_digest: target_digest, pushed_at: OLD_PUSH, platform_digests: [["linux", "amd64", "sha256:#{'a' * 63}1"]])
    ]
    releases = []
    assets = {}

    draft_added = false
    docker_hub = FakeDockerHub.new(
      tags: tags,
      on_list: lambda do |hub|
        if hub.authenticated? && !draft_added
          draft_added = true
          releases << {
            "id" => 77,
            "tag_name" => "v0.5.0",
            "draft" => true,
            "prerelease" => false,
            "assets" => [{ "name" => "runewarp-0.5.0-image.txt", "url" => "https://api.github.com/assets/77" }]
          }
          assets["https://api.github.com/assets/77"] = "docker.io/runewarp/runewarp@#{target_digest}\n"
        end
      end
    )
    github_releases = FakeGitHubReleases.new(releases: releases, assets: assets)

    result = Runewarp::DockerPrune.run!(
      image_repository: "docker.io/runewarp/runewarp",
      docker_hub: docker_hub,
      github_releases: github_releases,
      now: NOW,
      delete: true,
      docker_username: "runewarpbot",
      docker_token: "dckr_pat_example",
      output: StringIO.new
    )

    assert_empty(docker_hub.deleted_tags)
    assert_empty(result[:pruned])
    kept_by_tag = result[:kept].to_h { |entry| [entry[:tag], entry[:reason]] }
    assert_includes(kept_by_tag.fetch("aaaaaaaaaaaa"), "changed during recheck")
  end

  def test_protected_tag_with_null_images_resolves_platform_digests_from_registry
    main_idx = digest("1")
    main_arm64 = digest("3")
    tags = [
      { "name" => "main", "digest" => main_idx, "tag_last_pushed" => RECENT_PUSH, "images" => nil },
      make_tag(name: "111111111111-arm64", index_digest: "sha256:#{'1' * 63}b", pushed_at: OLD_PUSH, platform_digests: [["linux", "arm64", main_arm64]])
    ]

    docker_hub = FakeDockerHub.new(tags: tags, manifest_digests: { main_idx => [main_arm64] })
    result = Runewarp::DockerPrune.run!(
      image_repository: "docker.io/runewarp/runewarp",
      docker_hub: docker_hub,
      github_releases: FakeGitHubReleases.new(releases: []),
      now: NOW,
      delete: false,
      output: StringIO.new
    )

    assert_empty(result[:pruned])
    kept_by_tag = result[:kept].to_h { |entry| [entry[:tag], entry[:reason]] }
    assert_includes(kept_by_tag.fetch("111111111111-arm64"), ":main")
  end

  def test_candidate_with_null_images_resolves_platform_digests_from_registry
    main_idx = digest("1")
    main_amd64 = digest("2")
    wrapper_idx = "sha256:#{'1' * 63}a"
    tags = [
      make_tag(name: "main", index_digest: main_idx, pushed_at: RECENT_PUSH, platform_digests: [["linux", "amd64", main_amd64]]),
      { "name" => "111111111111-amd64", "digest" => wrapper_idx, "tag_last_pushed" => OLD_PUSH, "images" => nil }
    ]

    docker_hub = FakeDockerHub.new(tags: tags, manifest_digests: { wrapper_idx => [main_amd64] })
    result = Runewarp::DockerPrune.run!(
      image_repository: "docker.io/runewarp/runewarp",
      docker_hub: docker_hub,
      github_releases: FakeGitHubReleases.new(releases: []),
      now: NOW,
      delete: false,
      output: StringIO.new
    )

    assert_empty(result[:pruned])
    kept_by_tag = result[:kept].to_h { |entry| [entry[:tag], entry[:reason]] }
    assert_includes(kept_by_tag.fetch("111111111111-amd64"), ":main")
  end

  def test_candidate_with_missing_images_is_kept_when_registry_resolution_fails_or_is_inconclusive
    inconclusive_idx = digest("a")
    failing_idx = digest("b")
    resolved_unprotected_idx = digest("c")
    resolved_unprotected_amd64 = "sha256:#{'c' * 63}1"
    tags = [
      { "name" => "aaaaaaaaaaaa-amd64", "digest" => inconclusive_idx, "tag_last_pushed" => OLD_PUSH, "images" => nil },
      { "name" => "bbbbbbbbbbbb-amd64", "digest" => failing_idx, "tag_last_pushed" => OLD_PUSH, "images" => [] },
      { "name" => "cccccccccccc-amd64", "digest" => resolved_unprotected_idx, "tag_last_pushed" => OLD_PUSH, "images" => nil }
    ]

    docker_hub = FakeDockerHub.new(
      tags: tags,
      manifest_digests: {
        inconclusive_idx => [],
        failing_idx => -> { raise Runewarp::Error, "HTTP 503 Service Unavailable" },
        resolved_unprotected_idx => [resolved_unprotected_amd64]
      }
    )
    result = Runewarp::DockerPrune.run!(
      image_repository: "docker.io/runewarp/runewarp",
      docker_hub: docker_hub,
      github_releases: FakeGitHubReleases.new(releases: []),
      now: NOW,
      delete: false,
      output: StringIO.new
    )

    assert_equal(["cccccccccccc-amd64"], result[:pruned].map { |entry| entry[:tag] })
    kept_by_tag = result[:kept].to_h { |entry| [entry[:tag], entry[:reason]] }
    assert_includes(kept_by_tag.fetch("aaaaaaaaaaaa-amd64"), "inconclusive")
    assert_includes(kept_by_tag.fetch("bbbbbbbbbbbb-amd64"), "503")
  end

  def test_release_image_record_matches_exact_version_asset_ignoring_wrong_version_assets
    real_digest = digest("a")
    real_amd64 = "sha256:#{'a' * 63}1"
    wrong_version_digest = digest("b")
    wrong_version_amd64 = "sha256:#{'b' * 63}1"
    tags = [
      make_tag(name: "aaaaaaaaaaaa", index_digest: real_digest, pushed_at: OLD_PUSH, platform_digests: [["linux", "amd64", real_amd64]]),
      make_tag(name: "bbbbbbbbbbbb", index_digest: wrong_version_digest, pushed_at: OLD_PUSH, platform_digests: [["linux", "amd64", wrong_version_amd64]])
    ]
    releases = [
      {
        "id" => 40,
        "tag_name" => "v0.4.0",
        "draft" => false,
        "prerelease" => false,
        "assets" => [
          { "name" => "runewarp-0.3.0-image.txt", "url" => "https://api.github.com/assets/wrong-version" },
          { "name" => "runewarp-0.4.0-image.txt", "url" => "https://api.github.com/assets/real" }
        ]
      }
    ]
    assets = {
      "https://api.github.com/assets/wrong-version" => "docker.io/runewarp/runewarp@#{wrong_version_digest}\n",
      "https://api.github.com/assets/real" => "docker.io/runewarp/runewarp@#{real_digest}\n"
    }

    result = Runewarp::DockerPrune.run!(
      image_repository: "docker.io/runewarp/runewarp",
      docker_hub: FakeDockerHub.new(tags: tags),
      github_releases: FakeGitHubReleases.new(releases: releases, assets: assets),
      now: NOW,
      delete: false,
      output: StringIO.new
    )

    assert_equal(["bbbbbbbbbbbb"], result[:pruned].map { |entry| entry[:tag] })
    kept_by_tag = result[:kept].to_h { |entry| [entry[:tag], entry[:reason]] }
    assert_includes(kept_by_tag.fetch("aaaaaaaaaaaa"), "runewarp-0.4.0-image.txt")
  end

  def test_missing_timestamp_is_kept_and_draft_body_fallback_protects_candidate
    body_digest = digest("9")
    tags = [
      make_tag(name: "dddddddddddd", index_digest: digest("8"), pushed_at: nil),
      make_tag(name: "eeeeeeeeeeee", index_digest: body_digest, pushed_at: OLD_PUSH)
    ]
    releases = [
      {
        "id" => 10,
        "tag_name" => "v0.6.0",
        "draft" => true,
        "prerelease" => false,
        "assets" => [],
        "body" => "Candidate image: `docker pull runewarp/runewarp@#{body_digest}`"
      }
    ]

    result = Runewarp::DockerPrune.run!(
      image_repository: "docker.io/runewarp/runewarp",
      docker_hub: FakeDockerHub.new(tags: tags),
      github_releases: FakeGitHubReleases.new(releases: releases),
      now: NOW,
      delete: false,
      output: StringIO.new
    )

    assert_empty(result[:pruned])
    kept_by_tag = result[:kept].to_h { |entry| [entry[:tag], entry[:reason]] }
    assert_includes(kept_by_tag.fetch("dddddddddddd"), "tag_last_pushed")
    assert_includes(kept_by_tag.fetch("eeeeeeeeeeee"), "draft release v0.6.0")
  end

def sig_tag(subject_digest, pushed_at:)
  make_tag(name: "#{subject_digest.sub(':', '-')}.sig", index_digest: "sha256:#{'f' * 63}0", pushed_at: pushed_at)
end

def run_prune(tags:, releases: [], assets: {}, manifest_digests: {}, delete: false, **options)
  docker_hub = FakeDockerHub.new(tags: tags, manifest_digests: manifest_digests)
  credentials = delete ? { docker_username: "runewarpbot", docker_token: "dckr_pat_example" } : {}
  result = Runewarp::DockerPrune.run!(
    image_repository: "docker.io/runewarp/runewarp",
    docker_hub: docker_hub,
    github_releases: FakeGitHubReleases.new(releases: releases, assets: assets),
    now: NOW,
    delete: delete,
    output: StringIO.new,
    **credentials,
    **options
  )
  [result, docker_hub]
end

def test_delete_mode_prunes_orphaned_old_signature_tag
  orphan = sig_tag(digest("e"), pushed_at: OLD_PUSH)

  result, docker_hub = run_prune(tags: [orphan], delete: true)

  assert_equal([orphan["name"]], docker_hub.deleted_tags)
  assert_equal([orphan["name"]], result[:pruned].map { |entry| entry[:tag] })
end

  def test_signature_tags_for_protected_digests_or_within_retention_are_kept
    main_idx = digest("1")
    main_amd64 = digest("2")
    release_idx = digest("3")
    draft_idx = digest("4")
    young_subject = digest("5")
    tags = [
      make_tag(name: "main", index_digest: main_idx, pushed_at: RECENT_PUSH, platform_digests: [["linux", "amd64", main_amd64]]),
      sig_tag(main_idx, pushed_at: OLD_PUSH),
      sig_tag(main_amd64, pushed_at: OLD_PUSH),
      sig_tag(release_idx, pushed_at: OLD_PUSH),
      sig_tag(draft_idx, pushed_at: OLD_PUSH),
      sig_tag(young_subject, pushed_at: RECENT_PUSH)
    ]
    releases = [
      { "id" => 1, "tag_name" => "v0.4.0", "draft" => false, "assets" => [{ "name" => "runewarp-0.4.0-image.txt", "url" => "https://api.github.com/assets/1" }] },
      { "id" => 2, "tag_name" => "v0.5.0", "draft" => true, "assets" => [{ "name" => "runewarp-0.5.0-image.txt", "url" => "https://api.github.com/assets/2" }] }
    ]
    assets = {
      "https://api.github.com/assets/1" => "docker.io/runewarp/runewarp@#{release_idx}\n",
      "https://api.github.com/assets/2" => "docker.io/runewarp/runewarp@#{draft_idx}\n"
    }

    result, docker_hub = run_prune(
      tags: tags,
      releases: releases,
      assets: assets,
      manifest_digests: { release_idx => [digest("6")], draft_idx => [digest("7")] },
      delete: true
    )

    assert_empty(docker_hub.deleted_tags)
    kept_by_tag = result[:kept].to_h { |entry| [entry[:tag], entry[:reason]] }
    assert_includes(kept_by_tag.fetch("sha256-#{'1' * 64}.sig"), ":main tag")
    assert_includes(kept_by_tag.fetch("sha256-#{'2' * 64}.sig"), "platform manifest of :main tag")
    assert_includes(kept_by_tag.fetch("sha256-#{'3' * 64}.sig"), "published release v0.4.0")
    assert_includes(kept_by_tag.fetch("sha256-#{'4' * 64}.sig"), "draft release v0.5.0")
    assert_includes(kept_by_tag.fetch("sha256-#{'5' * 64}.sig"), "90-day retention window")
  end

  def test_delete_mode_rechecks_signature_subject_protection_before_each_delete
    first_subject = digest("a")
    second_subject = digest("b")
    first_sig = sig_tag(first_subject, pushed_at: OLD_PUSH)
    second_sig = sig_tag(second_subject, pushed_at: OLD_PUSH)
    releases = []
    assets = {}
    docker_hub = FakeDockerHub.new(
      tags: [first_sig, second_sig],
      manifest_digests: { second_subject => [digest("c")] },
      on_delete: lambda do |deleted_tag|
        next unless deleted_tag == first_sig["name"]

        releases << { "id" => 5, "tag_name" => "v0.6.0", "draft" => true, "assets" => [{ "name" => "runewarp-0.6.0-image.txt", "url" => "https://api.github.com/assets/5" }] }
        assets["https://api.github.com/assets/5"] = "docker.io/runewarp/runewarp@#{second_subject}\n"
      end
    )

    result = Runewarp::DockerPrune.run!(
      image_repository: "docker.io/runewarp/runewarp",
      docker_hub: docker_hub,
      github_releases: FakeGitHubReleases.new(releases: releases, assets: assets),
      now: NOW,
      delete: true,
      docker_username: "runewarpbot",
      docker_token: "dckr_pat_example",
      output: StringIO.new
    )

    assert_equal([first_sig["name"]], docker_hub.deleted_tags)
    kept_by_tag = result[:kept].to_h { |entry| [entry[:tag], entry[:reason]] }
    assert_includes(kept_by_tag.fetch(second_sig["name"]), "draft release v0.6.0")
  end

  def test_keep_tags_protect_their_index_and_platform_digests
    pinned_idx = digest("a")
    pinned_amd64 = digest("b")
    tags = [
      make_tag(name: "aaaaaaaaaaaa", index_digest: pinned_idx, pushed_at: OLD_PUSH, platform_digests: [["linux", "amd64", pinned_amd64]]),
      make_tag(name: "aaaaaaaaaaaa-amd64", index_digest: pinned_amd64, pushed_at: OLD_PUSH),
      sig_tag(pinned_idx, pushed_at: OLD_PUSH),
      make_tag(name: "cccccccccccc", index_digest: digest("c"), pushed_at: OLD_PUSH, platform_digests: [["linux", "amd64", digest("d")]])
    ]

    result, = run_prune(tags: tags, keep_tags: ["aaaaaaaaaaaa"])

    assert_equal(["cccccccccccc"], result[:pruned].map { |entry| entry[:tag] })
    kept_by_tag = result[:kept].to_h { |entry| [entry[:tag], entry[:reason]] }
    assert_includes(kept_by_tag.fetch("aaaaaaaaaaaa"), "--keep-tag :aaaaaaaaaaaa")
    assert_includes(kept_by_tag.fetch("aaaaaaaaaaaa-amd64"), "platform manifest of --keep-tag :aaaaaaaaaaaa")
    assert_includes(kept_by_tag.fetch("sha256-#{'a' * 64}.sig"), "--keep-tag :aaaaaaaaaaaa")
  end

  def test_zero_retention_days_makes_every_unprotected_commit_tag_eligible
    tags = [
      make_tag(name: "main", index_digest: digest("1"), pushed_at: RECENT_PUSH, platform_digests: [["linux", "amd64", digest("2")]]),
      make_tag(name: "111111111111", index_digest: digest("1"), pushed_at: RECENT_PUSH, platform_digests: [["linux", "amd64", digest("2")]]),
      make_tag(name: "aaaaaaaaaaaa", index_digest: digest("a"), pushed_at: RECENT_PUSH, platform_digests: [["linux", "amd64", digest("b")]]),
      make_tag(name: "cccccccccccc", index_digest: digest("c"), pushed_at: "2026-12-06T11:59:00Z", platform_digests: [["linux", "amd64", digest("d")]])
    ]

    result, = run_prune(tags: tags, retention_days: 0)

    assert_equal(%w[aaaaaaaaaaaa cccccccccccc], result[:pruned].map { |entry| entry[:tag] })
    assert_equal(["111111111111"], result[:kept].map { |entry| entry[:tag] })
  end

  def test_cli_parses_retention_days_and_repeated_keep_tags_and_rejects_invalid_values
    # An invalid image repository stops the CLI after option parsing and before any network call.
    parsed = run_command(
      ruby_script("scripts", "prune-docker-commit-tags"),
      "--retention-days", "0", "--keep-tag", "aaaaaaaaaaaa", "--keep-tag", "bbbbbbbbbbbb", "--image-repository", "invalid"
    )
    refute(parsed.success?)
    assert_includes(parsed.stderr, "--image-repository must be")

    ["-1", "1.5", "ninety", ""].each do |value|
      invalid = run_command(ruby_script("scripts", "prune-docker-commit-tags"), "--retention-days", value)
      refute(invalid.success?, "--retention-days #{value.inspect} must be rejected")
      assert_includes(invalid.stderr, "--retention-days must be a non-negative integer")
    end

    empty_keep = run_command(ruby_script("scripts", "prune-docker-commit-tags"), "--keep-tag", "")
    refute(empty_keep.success?)
    assert_includes(empty_keep.stderr, "--keep-tag must not be empty")
  end

  def test_unresolvable_keep_tag_fails_closed
    tags = [make_tag(name: "cccccccccccc", index_digest: digest("c"), pushed_at: OLD_PUSH, platform_digests: [["linux", "amd64", digest("d")]])]

    error = assert_raises(Runewarp::Error) do
      run_prune(tags: tags, keep_tags: ["bbbbbbbbbbbb"])
    end

    assert_includes(error.message, "--keep-tag bbbbbbbbbbbb")
  end

  def test_malformed_signature_tags_are_kept_and_bare_digest_tags_are_ignored
    tags = [
      make_tag(name: "sha256-#{'e' * 63}.sig", index_digest: digest("a"), pushed_at: OLD_PUSH),
      make_tag(name: "sha256-#{'E' * 64}.sig", index_digest: digest("b"), pushed_at: OLD_PUSH),
      make_tag(name: "sha256-#{'e' * 64}", index_digest: digest("c"), pushed_at: OLD_PUSH)
    ]

    result, docker_hub = run_prune(tags: tags, delete: true)

    assert_empty(docker_hub.deleted_tags)
    assert_empty(result[:pruned])
    kept_by_tag = result[:kept].to_h { |entry| [entry[:tag], entry[:reason]] }
    assert_includes(kept_by_tag.fetch("sha256-#{'e' * 63}.sig"), "malformed signature tag")
    assert_includes(kept_by_tag.fetch("sha256-#{'E' * 64}.sig"), "malformed signature tag")
    refute(kept_by_tag.key?("sha256-#{'e' * 64}"), "bare sha256-<hex> tags are not prune candidates")
  end

  FakeHttpResponse = Struct.new(:code, :message, :body, :headers) do
    def [](key)
      (headers || {})[key.downcase]
    end
  end

  def test_github_releases_adapter_paginates_and_strips_auth_on_asset_redirect
    requests = []
    requester = lambda do |uri, request|
      requests << [uri.to_s, request["Accept"], request["Authorization"]]
      case uri.to_s
      when "https://api.github.com/repos/runewarp/runewarp/releases?per_page=100&page=1"
        batch = Array.new(100) { |i| { "id" => i + 1, "tag_name" => "v0.0.#{i + 1}", "draft" => false, "assets" => [] } }
        FakeHttpResponse.new("200", "OK", JSON.generate(batch), {})
      when "https://api.github.com/repos/runewarp/runewarp/releases?per_page=100&page=2"
        FakeHttpResponse.new("200", "OK", JSON.generate([{ "id" => 101, "tag_name" => "v1.0.0", "draft" => true, "assets" => [] }]), {})
      when "https://api.github.com/repos/runewarp/runewarp/releases/assets/55"
        FakeHttpResponse.new("302", "Found", "", { "location" => "https://objects.githubusercontent.com/signed-asset" })
      when "https://objects.githubusercontent.com/signed-asset"
        FakeHttpResponse.new("200", "OK", "docker.io/runewarp/runewarp@sha256:#{'a' * 64}\n", {})
      else
        raise "unexpected URL: #{uri}"
      end
    end

    adapter = Runewarp::DockerPrune::GitHubReleases.new(
      repository: "runewarp/runewarp",
      token: "ghs_secret",
      requester: requester
    )

    releases = adapter.list_releases
    assert_equal(101, releases.length)
    assert_equal(true, releases.last["draft"])

    body = adapter.download_asset("name" => "runewarp-1.0.0-image.txt", "url" => "https://api.github.com/repos/runewarp/runewarp/releases/assets/55")
    assert_equal("docker.io/runewarp/runewarp@sha256:#{'a' * 64}\n", body)

    api_asset_req = requests.find { |r| r[0].include?("/releases/assets/55") }
    storage_req = requests.find { |r| r[0].include?("objects.githubusercontent.com") }
    assert_equal("application/octet-stream", api_asset_req[1])
    assert_equal("Bearer ghs_secret", api_asset_req[2])
    assert_nil(storage_req[2], "must not leak GitHub token to redirected storage host")
  end

  def test_cli_delete_is_restricted_to_github_actions_and_requires_tokens
    non_workflow = run_command(
      ruby_script("scripts", "prune-docker-commit-tags"),
      "--delete",
      env: {
        "GITHUB_ACTIONS" => "",
        "GITHUB_TOKEN" => "ghs_example",
        "DOCKER_USERNAME" => "runewarpbot",
        "DOCKER_TOKEN" => "dckr_pat_example"
      }
    )

    refute(non_workflow.success?)
    assert_includes(non_workflow.stderr, "GITHUB_ACTIONS")

    missing_github = run_command(
      ruby_script("scripts", "prune-docker-commit-tags"),
      "--delete",
      env: {
        "GITHUB_ACTIONS" => "true",
        "GITHUB_TOKEN" => "",
        "DOCKER_USERNAME" => "runewarpbot",
        "DOCKER_TOKEN" => "dckr_pat_example"
      }
    )

    refute(missing_github.success?)
    assert_includes(missing_github.stderr, "GITHUB_TOKEN")

    missing_docker = run_command(
      ruby_script("scripts", "prune-docker-commit-tags"),
      "--delete",
      env: {
        "GITHUB_ACTIONS" => "true",
        "GITHUB_TOKEN" => "ghs_example",
        "DOCKER_USERNAME" => "runewarpbot",
        "DOCKER_TOKEN" => ""
      }
    )

    refute(missing_docker.success?)
    assert_includes(missing_docker.stderr, "DOCKER_TOKEN")
  end

  def test_cli_local_delete_requires_operator_and_still_requires_tokens
    local_env = {
      "GITHUB_ACTIONS" => "",
      "GITHUB_TOKEN" => "gho_example",
      "DOCKER_USERNAME" => "maintainer",
      "DOCKER_TOKEN" => "dckr_pat_example"
    }

    without_operator = run_command(ruby_script("scripts", "prune-docker-commit-tags"), "--delete", env: local_env)
    refute(without_operator.success?)
    assert_includes(without_operator.stderr, "--operator")

    missing_github = run_command(ruby_script("scripts", "prune-docker-commit-tags"), "--delete", "--operator", env: local_env.merge("GITHUB_TOKEN" => ""))
    refute(missing_github.success?)
    assert_includes(missing_github.stderr, "GITHUB_TOKEN is required")

    # With --operator the guard passes and the run reaches the Docker credential checks.
    missing_user = run_command(ruby_script("scripts", "prune-docker-commit-tags"), "--delete", "--operator", env: local_env.merge("DOCKER_USERNAME" => ""))
    refute(missing_user.success?)
    assert_includes(missing_user.stderr, "DOCKER_USERNAME is required")

    missing_docker = run_command(ruby_script("scripts", "prune-docker-commit-tags"), "--delete", "--operator", env: local_env.merge("DOCKER_TOKEN" => ""))
    refute(missing_docker.success?)
    assert_includes(missing_docker.stderr, "DOCKER_TOKEN is required")
  end
end
