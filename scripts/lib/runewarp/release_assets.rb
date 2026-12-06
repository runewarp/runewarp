# frozen_string_literal: true

require "digest"
require "json"

module Runewarp
  # Stages release archives and the manifest on a draft GitHub Release through `gh`.
  # Releases here are immutable once published, so staging never publishes, never
  # overwrites a versioned asset, and treats a published release as final.
  module ReleaseAssets
    module_function

    UPLOAD_ATTEMPTS = 3
    LOOKUP_ATTEMPTS = 5
    LOOKUP_DELAY_SECONDS = 2

    def stage!(tag:, version:, repository:, notes_path:, assets_dir: nil, notes_only: false, release_commit: nil, retry_delay_seconds: LOOKUP_DELAY_SECONDS)
      Core.validate_retry_options!(LOOKUP_ATTEMPTS, retry_delay_seconds)

      if notes_only
        refresh_notes_only!(tag: tag, version: version, repository: repository, notes_path: notes_path)
        return
      end

      assets = local_assets(assets_dir, version)
      verify_attestations!(assets, repository: repository, tag: tag, release_commit: release_commit)

      release = find_release(repository, tag, version: version, release_commit: release_commit)
      if release && !release["draft"]
        finish_published!(release, assets, tag: tag, version: version, repository: repository, notes_path: notes_path)
        return
      end

      Core.section("Staging draft release #{tag}")
      rebound = false
      # The notes advertise the archives, so a new draft starts without notes and
      # gets them only after every asset is verified on it.
      if release.nil?
        release_id, created = create_or_recover_draft_release!(
          repository,
          tag: tag,
          version: version,
          release_commit: release_commit,
          retry_delay_seconds: retry_delay_seconds
        )
        release = fetch_release_by_id!(repository, release_id, retry_delay_seconds: retry_delay_seconds)
        Core.note(created ? "Created draft release #{tag} (id #{release_id})" : "Adopted draft release #{tag} (id #{release_id}) after lost create response")
      else
        release_id = release.fetch("id")
        release = fetch_release_by_id!(repository, release_id, retry_delay_seconds: retry_delay_seconds)
      end

      release, repaired = ensure_draft_binding!(
        repository,
        release,
        tag: tag,
        release_commit: release_commit,
        retry_delay_seconds: retry_delay_seconds,
        allow_repair: !rebound
      )
      rebound ||= repaired

      assets.each { |name, asset| stage_asset!(repository, tag, release_id, name, asset, retry_delay_seconds: retry_delay_seconds) }

      release = fetch_release_by_id!(repository, release_id, retry_delay_seconds: retry_delay_seconds)
      release, _repaired = ensure_draft_binding!(
        repository,
        release,
        tag: tag,
        release_commit: release_commit,
        retry_delay_seconds: retry_delay_seconds,
        allow_repair: !rebound
      )
      missing = missing_assets(release, assets)
      Core.die("draft release #{tag} is missing #{missing.join(', ')} after staging") unless missing.empty?

      verify_remote_tag!(repository, tag, release_commit)
      update_notes!(repository, release, version, notes_path)
      Core.note("Wrote notes on draft release #{tag}")
      Core.success("draft release #{tag} holds every release asset")
    end

    def refresh_notes_only!(tag:, version:, repository:, notes_path:)
      Core.section("Refreshing release notes for #{tag}")
      release = find_release(repository, tag)
      Core.die("release #{tag} does not exist; notes-only never creates a release") if release.nil?

      update_notes!(repository, release, version, notes_path)
      Core.success("refreshed notes on release #{tag}")
    end

    def finish_published!(release, assets, tag:, version:, repository:, notes_path:)
      Core.section("Checking published release #{tag}")
      missing = missing_assets(release, assets)
      unless missing.empty?
        Core.die("published release #{tag} is missing #{missing.join(', ')}; published releases are immutable, so cut a new release tag (use --notes-only only for releases that predate archives)")
      end

      update_notes!(repository, release, version, notes_path)
      Core.success("published release #{tag} is complete; refreshed its notes")
    end

    def expected_asset_names(version, include_image_record: true)
      names = ReleaseArchives.release_file_names(version)
      names += [ReleaseArchives.image_record_name(version)] if include_image_record
      names.sort
    end

    def local_assets(assets_dir, version, include_image_record: true)
      expected_asset_names(version, include_image_record: include_image_record).to_h do |name|
        path = File.join(assets_dir, name)
        Core.die("release asset #{path} is missing") unless File.file?(path)

        [name, { path: path, digest: "sha256:#{Digest::SHA256.file(path).hexdigest}" }]
      end
    end

    # Every asset must carry a build provenance attestation from this repository's
    # release workflow, run for the release tag at the release commit.
    def verify_attestations!(assets, repository:, tag:, release_commit:)
      Core.section("Verifying asset attestations")
      Core.die("RELEASE_COMMIT is required to verify asset attestations") if release_commit.nil? || release_commit.empty?

      assets.each do |name, asset|
        Shell.capture!(
          "gh", "attestation", "verify", asset[:path],
          "--repo", repository,
          "--signer-workflow", "#{repository}/#{ReleaseArchives::RELEASE_WORKFLOW_PATH}",
          "--source-ref", "refs/tags/#{tag}",
          "--source-digest", release_commit
        )
        Core.note("#{name}: attestation verifies")
      end
    end

    # Lists releases rather than looking one up by tag, because the tag lookup never
    # returns drafts. A failed listing is an error, never an absent release.
    def find_release(repository, tag, version: nil, release_commit: nil)
      output = Shell.capture!("gh", "api", "--paginate", "repos/#{repository}/releases?per_page=100", "--jq", ".[]")
      releases = output.lines.map(&:strip).reject(&:empty?).map { |line| JSON.parse(line) }
      matches = releases.select { |release| release["tag_name"] == tag }
      Core.die("found #{matches.length} releases for #{tag}; expected at most one") if matches.length > 1
      return matches.first unless matches.empty?

      return nil if version.nil? && release_commit.nil?

      untagged = releases.select { |release| matching_untagged_draft?(release, version: version, release_commit: release_commit) }
      Core.die("found #{untagged.length} untagged draft releases for #{tag}; expected at most one") if untagged.length > 1

      untagged.first
    rescue Error => error
      Core.die("failed to list releases for #{repository}: #{error.message.delete_prefix('error: ')}")
    end

    def untagged_tag_name?(tag_name)
      tag_name.is_a?(String) && tag_name.start_with?("untagged-")
    end

    def matching_untagged_draft?(release, version:, release_commit:)
      return false unless release["draft"] && untagged_tag_name?(release["tag_name"])
      return false if version.to_s.empty? || release["name"] != version

      target = release["target_commitish"].to_s
      if !release_commit.to_s.empty? && target.match?(ReleaseMetadata::FULL_COMMIT_SHA) && target != release_commit
        return false
      end

      true
    end

    def create_or_recover_draft_release!(repository, tag:, version:, release_commit:, retry_delay_seconds: LOOKUP_DELAY_SECONDS)
      verify_remote_tag!(repository, tag, release_commit)
      begin
        [create_draft_release!(repository, tag: tag, version: version, release_commit: release_commit), true]
      rescue Error, JSON::ParserError => error
        Core.warn("creating draft release #{tag} failed (#{error.message.delete_prefix('error: ')}); checking releases before retrying")
        adopted = recover_draft_from_listing!(
          repository,
          tag: tag,
          version: version,
          release_commit: release_commit,
          retry_delay_seconds: retry_delay_seconds
        )
        return [adopted.fetch("id"), false] if adopted

        Core.die("creating draft release #{tag} did not return a response and no matching draft appeared after #{LOOKUP_ATTEMPTS} listing attempts; check GitHub Releases for an existing draft before rerunning staging to avoid creating a duplicate")
      end
    end

    def ensure_draft_binding!(repository, release, tag:, release_commit:, retry_delay_seconds: LOOKUP_DELAY_SECONDS, allow_repair: true)
      release_id = release.fetch("id")
      Core.die("release #{tag} (id #{release_id}) is not a draft") unless release["draft"] == true

      return [release, false] if release["tag_name"] == tag

      if untagged_tag_name?(release["tag_name"]) && allow_repair
        verify_remote_tag!(repository, tag, release_commit)
        Core.warn("draft release #{release_id} has tag_name #{release['tag_name']}; rebinding to #{tag}")
        Shell.capture!(
          "gh", "api", "--method", "PATCH",
          "repos/#{repository}/releases/#{release_id}",
          "-f", "tag_name=#{tag}",
          "-f", "target_commitish=#{release_commit}"
        )
        rechecked = fetch_release_by_id!(repository, release_id, retry_delay_seconds: retry_delay_seconds)
        unless rechecked["draft"] == true && rechecked["tag_name"] == tag
          Core.die("draft release #{release_id} stayed bound to #{rechecked['tag_name'].inspect} (draft=#{rechecked['draft'].inspect}) after rebinding to #{tag}")
        end

        return [rechecked, true]
      end

      Core.die("draft release #{release_id} is bound to #{release['tag_name'].inspect}, expected #{tag}")
    end

    def verify_remote_tag!(repository, tag, release_commit)
      target_sha = verified_remote_tag_commit!(repository, tag)
      return if target_sha == release_commit

      Core.die("remote tag refs/tags/#{tag} peels to commit:#{target_sha}, expected commit:#{release_commit}")
    end

    def verified_remote_tag_commit!(repository, tag)
      ref_output = Shell.capture!("gh", "api", "repos/#{repository}/git/ref/tags/#{tag}")
      ref_data = JSON.parse(ref_output)
      ref_object = ref_data["object"]
      unless ref_object.is_a?(Hash) && ref_object["type"] == "tag" && !ref_object["sha"].to_s.empty?
        actual_type = ref_object.is_a?(Hash) ? ref_object["type"] : "unknown"
        Core.die("remote tag refs/tags/#{tag} is #{actual_type.inspect}, expected an annotated signed tag")
      end

      tag_sha = ref_object["sha"]
      tag_output = Shell.capture!("gh", "api", "repos/#{repository}/git/tags/#{tag_sha}")
      tag_object = JSON.parse(tag_output)
      if tag_object["tag"] != tag
        Core.die("remote tag refs/tags/#{tag} points to tag object for #{tag_object['tag'].inspect}")
      end

      verification = tag_object["verification"].is_a?(Hash) ? tag_object["verification"] : {}
      signature = verification["signature"].to_s
      Core.die("remote tag refs/tags/#{tag} is not signed") if signature.empty?
      unless verification["verified"] == true
        reason = verification["reason"] || "unverified"
        Core.die("remote tag refs/tags/#{tag} signature is not verified (#{reason})")
      end

      target_type = tag_object.dig("object", "type")
      target_sha = tag_object.dig("object", "sha")
      return target_sha if target_type == "commit" && target_sha.to_s.match?(ReleaseMetadata::FULL_COMMIT_SHA)

      Core.die("remote tag refs/tags/#{tag} peels to #{target_type}:#{target_sha}, expected a commit")
    rescue Error => error
      raise error if error.message.include?("remote tag refs/tags/#{tag}")

      Core.die("remote tag refs/tags/#{tag} could not be verified: #{error.message.delete_prefix('error: ')}")
    end

    def recover_draft_from_listing!(repository, tag:, version: nil, release_commit: nil, retry_delay_seconds: LOOKUP_DELAY_SECONDS)
      Core.validate_retry_options!(LOOKUP_ATTEMPTS, retry_delay_seconds)
      last_error = nil

      attempt = 1
      while attempt <= LOOKUP_ATTEMPTS
        begin
          found = find_release(repository, tag, version: version, release_commit: release_commit)
          if found
            Core.die("release #{tag} is already published") unless found["draft"]

            return found
          end
          last_error = nil
        rescue Error => error
          last_error = error
        end

        break if attempt == LOOKUP_ATTEMPTS

        Core.warn("draft release #{tag} not found on recovery attempt #{attempt}; retrying after #{retry_delay_seconds}s")
        sleep(retry_delay_seconds)
        attempt += 1
      end

      raise last_error if last_error

      nil
    end

    def create_draft_release!(repository, tag:, version:, release_commit:)
      output = Shell.capture!(
        "gh", "api", "--method", "POST",
        "repos/#{repository}/releases",
        "-f", "tag_name=#{tag}",
        "-f", "target_commitish=#{release_commit}",
        "-f", "name=#{version}",
        "-f", "body=",
        "-F", "draft=true"
      )
      parsed = JSON.parse(output)
      release_id = parsed["id"]
      Core.die("draft release #{tag} creation returned no release id") unless release_id.is_a?(Integer)

      release_id
    end

    def fetch_release_by_id!(repository, release_id, retry_delay_seconds: LOOKUP_DELAY_SECONDS)
      Core.retry_command(
        LOOKUP_ATTEMPTS,
        retry_delay_seconds,
        "draft release #{release_id} lookup",
        "draft release #{release_id} could not be read after #{LOOKUP_ATTEMPTS} attempts"
      ) do
        output = Shell.capture!("gh", "api", "repos/#{repository}/releases/#{release_id}")
        JSON.parse(output)
      end
    end

    def update_notes!(repository, release, version, notes_path)
      Shell.capture!("gh", "api", "--method", "PATCH", "repos/#{repository}/releases/#{release['id']}", "-f", "name=#{version}", "-F", "body=@#{notes_path}")
    end

    def missing_assets(release, assets)
      assets.filter_map do |name, asset|
        remote = Array(release["assets"]).find { |candidate| candidate["name"] == name }
        name unless remote && remote["state"] == "uploaded" && remote["digest"] == asset[:digest]
      end
    end

    def stage_asset!(repository, tag, release_id, name, asset, retry_delay_seconds: LOOKUP_DELAY_SECONDS)
      attempt = 1
      remote_assets = Array(fetch_release_by_id!(repository, release_id, retry_delay_seconds: retry_delay_seconds)["assets"])
      loop do
        existing = remote_assets.find { |candidate| candidate["name"] == name }
        if existing && existing["state"] == "uploaded"
          if existing["digest"] == asset[:digest]
            Core.skipped("#{name} is already on the draft")
            return
          end

          Core.die("#{name} on release #{tag} has #{existing['digest'] || 'no digest'}, expected #{asset[:digest]}; versioned assets are never overwritten")
        end

        if existing
          # Only the empty placeholder a failed upload leaves behind is safe to delete.
          unless existing["state"] == "starter" && existing["size"].to_i.zero?
            Core.die("#{name} on release #{tag} is #{existing['state']} with #{existing['size'].to_i} bytes; only an empty starter asset is cleaned up, so remove it by hand after checking it")
          end

          Core.warn("removing the empty starter asset #{name}")
          Shell.capture!("gh", "api", "--method", "DELETE", "repos/#{repository}/releases/assets/#{existing['id']}")
        end

        begin
          Shell.capture!(
            "gh", "api", "--method", "POST",
            "-H", "Content-Type: application/octet-stream",
            "https://uploads.github.com/repos/#{repository}/releases/#{release_id}/assets?name=#{name}",
            "--input", asset[:path]
          )
          Core.note("Uploaded #{name}")
          return
        rescue Error => error
          Core.die("uploading #{name} failed #{UPLOAD_ATTEMPTS} times: #{error.message.delete_prefix('error: ')}") if attempt >= UPLOAD_ATTEMPTS

          Core.warn("uploading #{name} failed on attempt #{attempt}; retrying")
          attempt += 1
          remote_assets = Array(fetch_release_by_id!(repository, release_id, retry_delay_seconds: retry_delay_seconds)["assets"])
        end
      end
    end
  end
end
