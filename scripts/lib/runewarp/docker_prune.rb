# frozen_string_literal: true

require "json"
require "net/http"
require "time"
require "uri"

module Runewarp
  # Prunes old Docker Hub commit tags and legacy cosign signature tags while
  # keeping every digest (and platform manifest) referenced by :main, version
  # tags, published releases (including legacy releases without an image
  # record), live draft release candidates, and operator --keep-tag pins.
  module DockerPrune
    COMMIT_TAG_PATTERN = /\A[0-9a-f]{12}(?:-amd64|-arm64)?\z/
    # Legacy cosign signature tags name their subject digest: sha256-<hex>.sig.
    SIGNATURE_TAG_PATTERN = /\Asha256-(?<hex>[0-9a-f]{64})\.sig\z/
    # Anything that looks like a signature tag is reported; malformed ones are kept.
    SIGNATURE_LIKE_TAG_PATTERN = /\Asha256-.*\.sig\z/
    VERSION_TAG_PATTERN = /\A(?:(?:0|[1-9]\d*)(?:\.(?:0|[1-9]\d*)){0,2}|latest)\z/
    IMAGE_RECORD_PATTERN = /\Arunewarp-\d+\.\d+\.\d+-image\.txt\z/
    DEFAULT_RETENTION_DAYS = 90
    SECONDS_PER_DAY = 86_400

    class GitHubReleases
      API_BASE = "https://api.github.com"

      def initialize(repository:, token:, requester: nil)
        @repository = repository
        @token = token
        @requester = requester || method(:perform_request)
      end

      def list_releases
        releases = []
        page = 1

        loop do
          uri = URI("#{API_BASE}/repos/#{@repository}/releases?per_page=100&page=#{page}")
          request = build_request(uri, accept: "application/vnd.github+json")
          response = request!(uri, request, "GitHub releases for #{@repository}")
          batch = parse_json!(response.body, "GitHub releases for #{@repository}")
          Core.die("GitHub releases response is not an array") unless batch.is_a?(Array)

          releases.concat(batch)
          break if batch.length < 100

          page += 1
        end

        releases
      end

      def download_asset(asset)
        url = asset.fetch("url")
        uri = URI(url)
        request = build_request(uri, accept: "application/octet-stream")
        response = follow_redirects!(uri, request, "GitHub release asset #{asset['name']}")
        response.body.to_s
      end

      private

      def build_request(uri, accept:)
        request = Net::HTTP::Get.new(uri)
        request["Accept"] = accept
        request["X-GitHub-Api-Version"] = "2022-11-28"
        request["Authorization"] = "Bearer #{@token}" unless @token.nil? || @token.empty?
        request
      end

      def follow_redirects!(uri, request, label, limit: 5)
        current_uri = uri
        current_request = request

        limit.times do
          response = @requester.call(current_uri, current_request)
          return response if response.code.start_with?("2")

          if %w[301 302 303 307 308].include?(response.code) && response["location"]
            current_uri = URI(response["location"])
            current_request = Net::HTTP::Get.new(current_uri)
            # Only send GitHub auth to api.github.com; redirected storage URLs use signed query params.
            if current_uri.host == "api.github.com" && !@token.nil? && !@token.empty?
              current_request["Authorization"] = "Bearer #{@token}"
            end
            next
          end

          Core.die("failed to fetch #{label}: HTTP #{response.code} #{response.message}")
        end

        Core.die("too many redirects fetching #{label}")
      rescue SocketError, SystemCallError, IOError => error
        Core.die("failed to reach #{label}: #{error.message}")
      end

      def request!(uri, request, label)
        response = @requester.call(uri, request)
        return response if response.code.start_with?("2")

        Core.die("failed to fetch #{label}: HTTP #{response.code} #{response.message}")
      rescue SocketError, SystemCallError, IOError => error
        Core.die("failed to reach #{label}: #{error.message}")
      end

      def parse_json!(body, label)
        JSON.parse(body.to_s)
      rescue JSON::ParserError
        Core.die("#{label} returned invalid JSON")
      end

      def perform_request(uri, request)
        Net::HTTP.start(uri.host, uri.port, use_ssl: uri.scheme == "https") do |http|
          http.request(request)
        end
      end
    end

    module_function

    def run!(
      image_repository:,
      docker_hub:,
      github_releases:,
      now: Time.now.utc,
      retention_days: DEFAULT_RETENTION_DAYS,
      keep_tags: [],
      delete: false,
      docker_username: nil,
      docker_token: nil,
      output: $stdout
    )
      if delete
        require_delete_credentials!(docker_username: docker_username, docker_token: docker_token)
      end

      cutoff = now - (retention_days * SECONDS_PER_DAY)

      Core.section(delete ? "Pruning Docker Hub commit and signature tags" : "Reporting Docker Hub commit and signature tags (report-only)")
      Core.note("Repository: #{image_repository}")
      Core.note("Cutoff: #{cutoff.utc.iso8601} (#{retention_days} days before #{now.utc.iso8601})")

      releases = github_releases.list_releases
      tags = docker_hub.list_tags
      protected_digests = build_protected_digests(
        tags: tags,
        releases: releases,
        image_repository: image_repository,
        docker_hub: docker_hub,
        github_releases: github_releases,
        keep_tags: keep_tags
      )

      kept = []
      candidates = []

      prune_candidate_tags(tags).each do |tag|
        decision = evaluate_tag(
          tag: tag,
          cutoff: cutoff,
          retention_days: retention_days,
          protected_digests: protected_digests,
          docker_hub: docker_hub
        )
        if decision[:action] == :keep
          kept << decision
        else
          candidates << decision
        end
      end

      pruned = if delete
        prune_candidates!(
          candidates: candidates,
          kept: kept,
          cutoff: cutoff,
          retention_days: retention_days,
          keep_tags: keep_tags,
          image_repository: image_repository,
          docker_hub: docker_hub,
          github_releases: github_releases,
          docker_username: docker_username,
          docker_token: docker_token
        )
      else
        candidates
      end

      kept.sort_by! { |entry| entry[:tag] }
      write_report(output: output, kept: kept, pruned: pruned, delete: delete)
      Core.success("#{delete ? 'pruned' : 'reported'} #{pruned.length} commit or signature tag(s); kept #{kept.length}")

      { kept: kept, pruned: pruned }
    end

    def require_delete_credentials!(docker_username:, docker_token:)
      if docker_username.nil? || docker_username.strip.empty?
        Core.die("DOCKER_USERNAME is required when deletion is enabled")
      end
      if docker_token.nil? || docker_token.strip.empty?
        Core.die("DOCKER_TOKEN is required when deletion is enabled (the release environment token needs Docker Hub Read, Write, Delete)")
      end
    end

    def prune_candidates!(candidates:, kept:, cutoff:, retention_days:, keep_tags:, image_repository:, docker_hub:, github_releases:, docker_username:, docker_token:)
      return [] if candidates.empty?

      auth_token = docker_hub.authenticate(username: docker_username, token: docker_token)
      pruned = []

      candidates.each do |candidate|
        fresh_releases = github_releases.list_releases
        fresh_release_records = fetch_release_records(
          releases: fresh_releases,
          image_repository: image_repository,
          github_releases: github_releases
        )
        fresh_tags = docker_hub.list_tags
        fresh_protected = build_protected_digests(
          tags: fresh_tags,
          releases: fresh_releases,
          image_repository: image_repository,
          docker_hub: docker_hub,
          github_releases: github_releases,
          keep_tags: keep_tags,
          preloaded_release_records: fresh_release_records
        )

        fresh_tag = fresh_tags.find { |tag| tag["name"] == candidate[:tag] }
        if fresh_tag.nil?
          kept << { tag: candidate[:tag], action: :keep, reason: "already removed before recheck" }
          next
        end

        fresh_decision = evaluate_tag(
          tag: fresh_tag,
          cutoff: cutoff,
          retention_days: retention_days,
          protected_digests: fresh_protected,
          docker_hub: docker_hub
        )

        if fresh_decision[:action] == :keep
          Core.note("Kept #{candidate[:tag]} on fresh recheck: #{fresh_decision[:reason]}")
          kept << fresh_decision
          next
        end

        confirm_reason = confirm_snapshot_unchanged(
          candidate_tag: fresh_tag,
          fresh_releases: fresh_releases,
          fresh_tags: fresh_tags,
          docker_hub: docker_hub,
          github_releases: github_releases
        )
        if confirm_reason
          Core.note("Kept #{candidate[:tag]} on fresh recheck: #{confirm_reason}")
          kept << { tag: candidate[:tag], action: :keep, reason: confirm_reason, pushed_at: fresh_decision[:pushed_at] }
          next
        end

        docker_hub.delete_tag(candidate[:tag], auth_token: auth_token)
        pruned << fresh_decision
      end

      pruned
    end

    def confirm_snapshot_unchanged(candidate_tag:, fresh_releases:, fresh_tags:, docker_hub:, github_releases:)
      confirm_releases = github_releases.list_releases
      if releases_fingerprint(confirm_releases) != releases_fingerprint(fresh_releases)
        return "GitHub releases changed during recheck"
      end

      confirm_tags = docker_hub.list_tags
      if protected_tag_digests(confirm_tags) != protected_tag_digests(fresh_tags)
        return ":main or version tags changed during recheck"
      end

      confirm_candidate = confirm_tags.find { |tag| tag["name"] == candidate_tag["name"] }
      return "already removed during recheck" if confirm_candidate.nil?

      if confirm_candidate["digest"].to_s != candidate_tag["digest"].to_s ||
         platform_digests_of(confirm_candidate).sort != platform_digests_of(candidate_tag).sort
        return "candidate tag changed during recheck"
      end

      nil
    end

    def releases_fingerprint(releases)
      releases.map do |release|
        assets = Array(release["assets"]).map do |asset|
          [asset["name"].to_s, asset["url"].to_s, asset["updated_at"].to_s, asset["digest"].to_s]
        end.sort
        [
          release["id"].to_s,
          release["tag_name"].to_s,
          release["draft"] == true ? "draft" : "published",
          release["body"].to_s,
          assets
        ]
      end.sort
    end

    def protected_tag_digests(tags)
      tags.each_with_object({}) do |tag, map|
        name = tag["name"].to_s
        next unless name == "main" || version_tag?(name)

        map[name] = [tag["digest"].to_s, platform_digests_of(tag).sort]
      end
    end

    def prune_candidate_tags(tags)
      tags.select { |tag| tag["name"].to_s.match?(COMMIT_TAG_PATTERN) || tag["name"].to_s.match?(SIGNATURE_LIKE_TAG_PATTERN) }
        .sort_by { |tag| tag["name"].to_s }
    end

    def version_tag?(name)
      name.match?(VERSION_TAG_PATTERN) && !name.match?(COMMIT_TAG_PATTERN)
    end

    def evaluate_tag(tag:, cutoff:, retention_days:, protected_digests:, docker_hub:)
      name = tag.fetch("name")
      if name.match?(SIGNATURE_LIKE_TAG_PATTERN) && !name.match?(SIGNATURE_TAG_PATTERN)
        return { tag: name, action: :keep, reason: "malformed signature tag (expected sha256-<64 lowercase hex>.sig)" }
      end

      pushed_raw = tag["tag_last_pushed"].to_s
      pushed_at = parse_timestamp(pushed_raw)
      if pushed_at.nil?
        return { tag: name, action: :keep, reason: "missing or invalid tag_last_pushed (#{pushed_raw.inspect})" }
      end

      if (signature = name.match(SIGNATURE_TAG_PATTERN))
        return evaluate_signature_tag(
          name: name,
          subject_digest: "sha256:#{signature[:hex]}",
          pushed_at: pushed_at,
          pushed_raw: pushed_raw,
          cutoff: cutoff,
          retention_days: retention_days,
          protected_digests: protected_digests
        )
      end

      reasons = protection_reasons(tag_digests(tag), protected_digests)
      unless reasons.empty?
        return { tag: name, action: :keep, reason: "protected by #{reasons.join(', ')}", pushed_at: pushed_raw }
      end

      if pushed_at >= cutoff
        return { tag: name, action: :keep, reason: "within #{retention_days}-day retention window (pushed #{pushed_raw})", pushed_at: pushed_raw }
      end

      if platform_digests_of(tag).empty?
        index_digest = tag["digest"].to_s
        if index_digest.empty?
          return { tag: name, action: :keep, reason: "missing digest and platform metadata (inconclusive)", pushed_at: pushed_raw }
        end

        resolved_digests = begin
          Array(docker_hub.manifest_digests(index_digest)).reject(&:empty?)
        rescue Error => error
          return { tag: name, action: :keep, reason: "failed to resolve platform digests from registry (#{error.message})", pushed_at: pushed_raw }
        end

        if resolved_digests.empty?
          return { tag: name, action: :keep, reason: "inconclusive platform metadata (no manifest digests resolved from registry)", pushed_at: pushed_raw }
        end

        resolved_reasons = protection_reasons(([index_digest] + resolved_digests).uniq, protected_digests)
        unless resolved_reasons.empty?
          return { tag: name, action: :keep, reason: "protected by #{resolved_reasons.join(', ')}", pushed_at: pushed_raw }
        end
      end

      { tag: name, action: :prune, reason: "older than #{retention_days} days (pushed #{pushed_raw})", pushed_at: pushed_raw }
    end

    # A signature tag's own digest is the signature payload, so protection
    # follows the subject digest named in the tag.
    def evaluate_signature_tag(name:, subject_digest:, pushed_at:, pushed_raw:, cutoff:, retention_days:, protected_digests:)
      reasons = protection_reasons([subject_digest], protected_digests)
      unless reasons.empty?
        return { tag: name, action: :keep, reason: "signs digest protected by #{reasons.join(', ')}", pushed_at: pushed_raw }
      end

      if pushed_at >= cutoff
        return { tag: name, action: :keep, reason: "within #{retention_days}-day retention window (pushed #{pushed_raw})", pushed_at: pushed_raw }
      end

      { tag: name, action: :prune, reason: "older than #{retention_days} days and signs unprotected #{subject_digest} (pushed #{pushed_raw})", pushed_at: pushed_raw }
    end

    def build_protected_digests(tags:, releases:, image_repository:, docker_hub:, github_releases:, keep_tags: [], preloaded_release_records: nil)
      protected_map = Hash.new { |hash, key| hash[key] = [] }
      tags_by_name = tags.each_with_object({}) { |tag, map| map[tag["name"]] = tag }
      tags_by_digest = tags.group_by { |tag| tag["digest"] }

      if (main_tag = tags_by_name["main"])
        protect_tag!(protected_map, main_tag, ":main tag", docker_hub: docker_hub)
      end

      tags.each do |tag|
        name = tag["name"].to_s
        next unless version_tag?(name)

        protect_tag!(protected_map, tag, "version tag :#{name}", docker_hub: docker_hub)
      end

      keep_tags.each do |name|
        keep_tag = tags_by_name[name]
        if keep_tag.nil? || tag_digests(keep_tag).empty?
          Core.die("--keep-tag #{name} does not resolve to a tagged image digest; refusing to prune")
        end

        protect_tag!(protected_map, keep_tag, "--keep-tag :#{name}", docker_hub: docker_hub)
      end

      release_records = preloaded_release_records || fetch_release_records(
        releases: releases,
        image_repository: image_repository,
        github_releases: github_releases
      )

      release_records.each do |record|
        case record[:kind]
        when :digest
          protect_digest!(
            protected_map,
            record[:digest],
            record[:reason],
            tags_by_digest: tags_by_digest,
            docker_hub: docker_hub
          )
        when :legacy_tag
          if (legacy_tag = tags_by_name[record[:version]])
            protect_tag!(protected_map, legacy_tag, record[:reason], docker_hub: docker_hub)
          end
        end
      end

      protected_map
    end

    def fetch_release_records(releases:, image_repository:, github_releases:)
      records = []

      releases.each do |release|
        tag_name = release["tag_name"].to_s
        is_draft = release["draft"] == true
        label = is_draft ? "draft release #{tag_name.empty? ? "id #{release['id']}" : tag_name}" : "published release #{tag_name}"

        image_assets = matching_image_record_assets(release, tag_name: tag_name)
        if !image_assets.empty?
          image_assets.each do |image_asset|
            content = github_releases.download_asset(image_asset).strip
            digest = ImageLineage.parse_source_digest!(content, image_repository: image_repository)
            records << { kind: :digest, digest: digest, reason: "#{label} (#{image_asset['name']})" }
          end
        elsif is_draft
          body_digest = extract_digest_from_body(release["body"].to_s, image_repository: image_repository)
          records << { kind: :digest, digest: body_digest, reason: "#{label} candidate" } if body_digest
        elsif ReleaseMetadata.stable_tag?(tag_name)
          version = ReleaseMetadata.version_from_tag(tag_name)
          records << { kind: :legacy_tag, version: version, reason: "legacy release #{tag_name} (tag :#{version})" }
        end
      end

      records
    end

    def matching_image_record_assets(release, tag_name:)
      assets = Array(release["assets"])
      if ReleaseMetadata.stable_tag?(tag_name)
        expected_name = ReleaseArchives.image_record_name(ReleaseMetadata.version_from_tag(tag_name))
        exact = assets.find { |asset| asset["name"].to_s == expected_name }
        return exact ? [exact] : []
      end

      assets.select { |asset| asset["name"].to_s.match?(IMAGE_RECORD_PATTERN) }
    end

    def protect_tag!(protected_map, tag, reason, docker_hub:)
      protect_with_platforms!(
        protected_map,
        digest: tag["digest"].to_s,
        platforms: platform_digests_of(tag),
        reason: reason,
        docker_hub: docker_hub
      )
    end

    def protect_digest!(protected_map, digest, reason, tags_by_digest:, docker_hub:)
      platforms = Array(tags_by_digest[digest]).flat_map { |tag| platform_digests_of(tag) }.uniq
      protect_with_platforms!(
        protected_map,
        digest: digest,
        platforms: platforms,
        reason: reason,
        docker_hub: docker_hub
      )
    end

    def protect_with_platforms!(protected_map, digest:, platforms:, reason:, docker_hub:)
      digest_str = digest.to_s
      add_reason!(protected_map, digest_str, reason) unless digest_str.empty?

      resolved_platforms = if platforms.empty? && !digest_str.empty?
        Array(docker_hub.manifest_digests(digest_str)).reject(&:empty?)
      else
        platforms
      end

      resolved_platforms.each do |platform_digest|
        next if platform_digest == digest_str

        add_reason!(protected_map, platform_digest, "platform manifest of #{reason}")
      end
    end

    def protection_reasons(digests, protected_digests)
      reasons = digests.flat_map { |d| protected_digests.fetch(d, []) }.uniq
      reasons.reject do |reason|
        reason.start_with?("platform manifest of ") && reasons.include?(reason.delete_prefix("platform manifest of "))
      end
    end

    def tag_digests(tag)
      digests = []
      index_digest = tag["digest"].to_s
      digests << index_digest unless index_digest.empty?
      digests.concat(platform_digests_of(tag))
      digests.uniq
    end

    def platform_digests_of(tag)
      Array(tag["images"]).map do |image|
        d = image["digest"].to_s
        d unless d.empty?
      end.compact
    end

    def add_reason!(protected_map, digest, reason)
      reasons = protected_map[digest]
      reasons << reason unless reasons.include?(reason)
    end

    def extract_digest_from_body(body, image_repository:)
      short_repo = image_repository.delete_prefix("docker.io/")
      pattern = /(?:docker\.io\/)?#{Regexp.escape(short_repo)}@(sha256:[0-9a-f]{64})/
      match = body.match(pattern)
      match && match[1]
    end

    def parse_timestamp(value)
      return nil if value.nil? || value.empty?

      Time.iso8601(value).utc
    rescue ArgumentError
      nil
    end

    def write_report(output:, kept:, pruned:, delete:)
      output.puts("==> Kept commit and signature tags (#{kept.length})")
      if kept.empty?
        output.puts("  - none")
      else
        kept.each { |entry| output.puts("  - #{entry[:tag]}: #{entry[:reason]}") }
      end

      header = delete ? "Pruned commit and signature tags" : "Would prune commit and signature tags"
      output.puts("")
      output.puts("==> #{header} (#{pruned.length})")
      if pruned.empty?
        output.puts("  - none")
      else
        pruned.each { |entry| output.puts("  - #{entry[:tag]}: #{entry[:reason]}") }
      end
    end
  end
end
