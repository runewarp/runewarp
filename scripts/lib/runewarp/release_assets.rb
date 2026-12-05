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

    def stage!(tag:, version:, repository:, notes_path:, assets_dir: nil, notes_only: false, release_commit: nil)
      if notes_only
        refresh_notes_only!(tag: tag, version: version, repository: repository, notes_path: notes_path)
        return
      end

      assets = local_assets(assets_dir, version)
      verify_attestations!(assets, repository: repository, tag: tag, release_commit: release_commit)

      release = find_release(repository, tag)
      if release && !release["draft"]
        finish_published!(release, assets, tag: tag, version: version, repository: repository, notes_path: notes_path)
        return
      end

      Core.section("Staging draft release #{tag}")
      # The notes advertise the archives, so a new draft starts without notes and
      # gets them only after every asset is verified on it.
      if release.nil?
        Shell.run!("gh", "release", "create", tag, "--repo", repository, "--draft", "--verify-tag", "--title", version, "--notes", "", out: $stderr)
        release = find_release(repository, tag) || Core.die("draft release #{tag} is missing after creation")
        Core.note("Created draft release #{tag}")
      end

      assets.each { |name, asset| stage_asset!(repository, tag, release["id"], name, asset) }

      release = find_release(repository, tag) || Core.die("draft release #{tag} disappeared while staging")
      missing = missing_assets(release, assets)
      Core.die("draft release #{tag} is missing #{missing.join(', ')} after staging") unless missing.empty?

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

    def local_assets(assets_dir, version)
      ReleaseArchives.release_file_names(version).to_h do |name|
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
    def find_release(repository, tag)
      output = Shell.capture!("gh", "api", "--paginate", "repos/#{repository}/releases?per_page=100", "--jq", ".[]")
      matches = output.lines.map(&:strip).reject(&:empty?).map { |line| JSON.parse(line) }.select { |release| release["tag_name"] == tag }
      Core.die("found #{matches.length} releases for #{tag}; expected at most one") if matches.length > 1

      matches.first
    rescue Error => error
      Core.die("failed to list releases for #{repository}: #{error.message.delete_prefix('error: ')}")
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

    def stage_asset!(repository, tag, release_id, name, asset)
      attempt = 1
      remote_assets = Array(find_release(repository, tag)&.fetch("assets", nil))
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
          remote_assets = Array(find_release(repository, tag)&.fetch("assets", nil))
        end
      end
    end
  end
end
