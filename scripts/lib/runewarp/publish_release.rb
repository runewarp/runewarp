# frozen_string_literal: true

require "digest"
require "json"
require_relative "npm_package"

module Runewarp
  # Validates a published GitHub Release before downstream publish channels promote
  # Docker tags, publish the crate, update the Homebrew tap, publish AUR packages,
  # publish or rehearse npm, or run post-publish verification.
  module PublishRelease
    RELEASE_EVENT_TARGETS = %w[docker crates homebrew aur verify].freeze
    VALID_TARGETS = %w[docker crates homebrew aur npm verify].freeze
    NPM_MIN_VERSION = NpmPackage::MIN_VERSION

    module_function

    def parse_targets(raw)
      text = raw.to_s
      Core.die("targets must list at least one of: #{VALID_TARGETS.join(', ')}") if text.strip.empty?

      tokens = text.split(",", -1).map(&:strip)
      Core.die("targets contains an empty entry") if tokens.any?(&:empty?)

      unknown = tokens - VALID_TARGETS
      Core.die("unknown publish target(s): #{unknown.join(', ')} (valid: #{VALID_TARGETS.join(', ')})") unless unknown.empty?
      Core.die("duplicate publish target(s) in #{text.inspect}") unless tokens.uniq.length == tokens.length

      tokens
    end

    def parse_dry_run(raw)
      return raw if raw == true || raw == false

      case raw.to_s.strip
      when "", "true" then true
      when "false" then false
      else Core.die("dry_run must be true or false, got #{raw.inspect}")
      end
    end

    def verify_release!(event_name:, repository:, image_repository:, release_id: nil, release_tag: nil, targets: nil, dry_run: nil, signer: ImageLineage::Cosign.new, github_output:)
      case event_name
      when "release"
        verify_release_event!(
          repository: repository,
          image_repository: image_repository,
          release_id: release_id,
          signer: signer,
          github_output: github_output
        )
      when "workflow_dispatch"
        verify_dispatch_event!(
          repository: repository,
          image_repository: image_repository,
          release_tag: release_tag,
          targets: targets,
          dry_run: dry_run,
          signer: signer,
          github_output: github_output
        )
      else
        Core.die("unsupported publish event #{event_name.inspect}")
      end
    end

    def verify_release_event!(repository:, image_repository:, release_id:, signer:, github_output:)
      Core.die("RELEASE_ID is required for release events") if release_id.to_s.strip.empty?

      release = fetch_release_by_id!(repository, release_id)
      tag = release["tag_name"].to_s
      if release["draft"] == true || release["prerelease"] == true || !ReleaseMetadata.stable_tag?(tag)
        Core.skipped("skipping release #{release['id']} (#{tag.inspect}, draft=#{release['draft']}, prerelease=#{release['prerelease']})")
        write_skip_outputs!(github_output)
        return
      end

      version = ReleaseMetadata.version_from_tag(tag)
      verify_published_release!(
        repository: repository,
        image_repository: image_repository,
        release: release,
        selected_targets: release_event_targets(version),
        dry_run: false,
        signer: signer,
        github_output: github_output
      )
    end

    def release_event_targets(version)
      return VALID_TARGETS if ReleaseContract.since?(version, NPM_MIN_VERSION)

      RELEASE_EVENT_TARGETS
    end

    def verify_dispatch_event!(repository:, image_repository:, release_tag:, targets:, dry_run:, signer:, github_output:)
      tag = release_tag.to_s.strip
      version = ReleaseMetadata.version_from_tag(tag)
      selected_targets = parse_targets(targets)
      is_dry_run = parse_dry_run(dry_run)
      validate_target_constraints!(tag: tag, version: version, selected_targets: selected_targets)

      release = fetch_published_release_by_tag!(repository, tag)
      Core.die("release #{tag} (id #{release['id']}) is still a draft") if release["draft"] == true
      Core.die("release #{tag} (id #{release['id']}) is a prerelease") if release["prerelease"] == true
      Core.die("release #{release['id']} has tag_name #{release['tag_name'].inspect}, expected #{tag}") unless release["tag_name"] == tag

      verify_published_release!(
        repository: repository,
        image_repository: image_repository,
        release: release,
        selected_targets: selected_targets,
        dry_run: is_dry_run,
        signer: signer,
        github_output: github_output
      )
    end

    def validate_target_constraints!(tag:, version:, selected_targets:)
      return unless selected_targets.include?("npm")

      unless ReleaseContract.since?(version, NPM_MIN_VERSION)
        Core.die("npm target requires release #{NPM_MIN_VERSION} or later; #{tag} is unsupported (0.3.0 is untouched)")
      end
    end

    def verify_published_release!(repository:, image_repository:, release:, selected_targets:, dry_run:, signer:, github_output:)
      tag = release.fetch("tag_name")
      version = ReleaseMetadata.version_from_tag(tag)
      validate_target_constraints!(tag: tag, version: version, selected_targets: selected_targets)
      release_id = release.fetch("id")
      docker_selected = selected_targets.include?("docker")

      Core.section("Verifying published release #{tag} (id #{release_id})")
      release_commit = ReleaseAssets.verified_remote_tag_commit!(repository, tag)
      Core.note("Signed tag commit: #{release_commit}")

      remote_assets = Array(release["assets"])
      non_uploaded = remote_assets.reject { |asset| asset["state"] == "uploaded" }.map { |asset| asset["name"] }
      Core.die("release #{tag} has non-uploaded assets: #{non_uploaded.join(', ')}") unless non_uploaded.empty?

      actual_names = remote_assets.map { |asset| asset["name"] }.sort
      expected_with_image = ReleaseAssets.expected_asset_names(version, include_image_record: true)
      expected_without_image = ReleaseAssets.expected_asset_names(version, include_image_record: false)

      has_image_record = if docker_selected
        unless actual_names == expected_with_image
          Core.die("release #{tag} has unexpected asset set: got #{actual_names.join(', ')}, expected #{expected_with_image.join(', ')}")
        end
        true
      elsif actual_names == expected_with_image
        true
      elsif actual_names == expected_without_image
        false
      else
        Core.die("release #{tag} has unexpected asset set: got #{actual_names.join(', ')}, expected #{expected_with_image.join(', ')} (or legacy #{expected_without_image.join(', ')})")
      end

      image_ref = ""
      image_digest = ""

      Core.with_temp_dir("verify-published-release") do |dir|
        Shell.run!("gh", "release", "download", tag, "--repo", repository, "--dir", dir, out: $stderr)

        assets = actual_names.to_h do |name|
          path = File.join(dir, name)
          Core.die("downloaded release asset #{name} is missing") unless File.file?(path)

          digest = "sha256:#{Digest::SHA256.file(path).hexdigest}"
          remote = remote_assets.find { |candidate| candidate["name"] == name }
          if remote && remote["digest"] && remote["digest"] != digest
            Core.die("downloaded asset #{name} has #{digest}, expected #{remote['digest']}")
          end

          [name, { path: path, digest: digest }]
        end

        ReleaseAssets.verify_attestations!(assets, repository: repository, tag: tag, release_commit: release_commit)
        ReleaseArchives.verify_checksum_manifest!(dir, version)

        Core.section("Verifying immutable GitHub release attestation")
        Shell.capture!("gh", "release", "verify", tag, "--repo", repository)
        Core.success("GitHub release #{tag} immutable attestation verified")

        if docker_selected
          image_record_path = File.join(dir, ReleaseArchives.image_record_name(version))
          image_ref = File.read(image_record_path, encoding: "utf-8").strip
          image_digest = ImageLineage.parse_source_digest!(image_ref, image_repository: image_repository)
          ImageLineage.verify_release_signature!(
            image_ref,
            identity_pattern: ImageLineage.signing_identity_pattern(repository, tag),
            signer: signer
          )
        elsif selected_targets.include?("verify") && has_image_record
          image_record_path = File.join(dir, ReleaseArchives.image_record_name(version))
          image_ref = File.read(image_record_path, encoding: "utf-8").strip
          image_digest = ImageLineage.parse_source_digest!(image_ref, image_repository: image_repository)
        end
      end

      Core.write_github_output(github_output, "should_publish", "true")
      Core.write_github_output(github_output, "dry_run", dry_run.to_s)
      Core.write_github_output(github_output, "release_id", release_id.to_s)
      Core.write_github_output(github_output, "release_tag", tag)
      Core.write_github_output(github_output, "release_version", version)
      Core.write_github_output(github_output, "release_commit", release_commit)
      Core.write_github_output(github_output, "image_ref", image_ref)
      Core.write_github_output(github_output, "image_digest", image_digest)
      VALID_TARGETS.each do |target|
        Core.write_github_output(github_output, "run_#{target}", selected_targets.include?(target).to_s)
      end

      Core.success("published release #{tag} verified for #{selected_targets.join(', ')} (dry_run=#{dry_run})")
    end

    def fetch_release_by_id!(repository, release_id)
      output = Shell.capture!("gh", "api", "repos/#{repository}/releases/#{release_id}")
      JSON.parse(output)
    rescue Error, JSON::ParserError => error
      Core.die("failed to fetch release #{release_id}: #{error.message.delete_prefix('error: ')}")
    end

    def fetch_published_release_by_tag!(repository, tag)
      output = Shell.capture!("gh", "api", "repos/#{repository}/releases/tags/#{tag}")
      JSON.parse(output)
    rescue Error, JSON::ParserError => error
      Core.die("failed to fetch published release for #{tag}: #{error.message.delete_prefix('error: ')}")
    end

    def write_skip_outputs!(github_output)
      Core.write_github_output(github_output, "should_publish", "false")
      Core.write_github_output(github_output, "dry_run", "true")
      VALID_TARGETS.each do |target|
        Core.write_github_output(github_output, "run_#{target}", "false")
      end
    end
  end
end
