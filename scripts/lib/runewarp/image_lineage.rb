# frozen_string_literal: true

require "digest"
require "json"

module Runewarp
  # Reads, verifies, signs, and promotes the trusted image lineage by digest:
  # candidate verification and signing in the tag run, and tag/alias promotion
  # in the publish workflow.
  module ImageLineage
    RELEASE_PLATFORMS = %w[linux/amd64 linux/arm64].freeze
    DIGEST_REF = /\A(?<repository>[^@\s]+)@(?<digest>sha256:[0-9a-f]{64})\z/
    ATTESTATION_TYPE = "attestation-manifest"

    BUILD_COMMIT_ARG = "build-arg:RUNEWARP_BUILD_COMMIT"
    SIGNING_ISSUER = "https://token.actions.githubusercontent.com"

    # Production adapters. Tests pass in-memory doubles with the same methods.
    class Registry
      def tag_exists?(image_ref)
        case (status = DockerHub.tag_status_from_image_ref(image_ref))
        when "200" then true
        when "404" then false
        else Core.die("unexpected Docker Hub tag lookup status for #{image_ref}: #{status}")
        end
      end

      def raw_manifest(image_ref)
        WorkflowHelpers.inspect_raw_manifest(image_ref)
      end

      def provenance(image_ref)
        Shell.capture!("docker", "buildx", "imagetools", "inspect", image_ref, "--format", "{{json .Provenance}}")
      end

      # The index `create` would push, without pushing it.
      def planned_index(tags:, source:)
        Shell.capture!("docker", "buildx", "imagetools", "create", "--dry-run", *tags.flat_map { |tag| ["-t", tag] }, source)
      end

      def create_index(tags:, source:)
        Shell.run!("docker", "buildx", "imagetools", "create", *tags.flat_map { |tag| ["-t", tag] }, source)
      end

      def version_output(image_ref, platform:)
        DistributionChecks.docker_registry_image_output(
          image_ref: image_ref,
          probe_arg: "--version",
          platform: platform,
          retry_attempts: 10,
          retry_delay_seconds: 30
        )
      end
    end

    class Cosign
      def verified?(image_ref, identity_pattern:)
        Shell.successful?("cosign", "verify", "--certificate-identity-regexp", identity_pattern, "--certificate-oidc-issuer", SIGNING_ISSUER, image_ref)
      end

      # Cosign v3 attaches a Sigstore bundle as an OCI 1.1 referrer of the digest, so
      # signing creates no tag.
      def sign(image_ref)
        Shell.run!("cosign", "sign", "--yes", image_ref)
      end
    end

    module_function

    # Verifies the newest trusted Images digest for the release commit, confirms the
    # planned-index dry-run digest matches, and cosign-signs the digest for the release
    # tag identity. Creates no Docker tags.
    def candidate!(image_repository:, images_lineages:, docker_tags:, release_commit:, release_version:, release_tag:, repository:, registry:, signer:, github_output:)
      Core.die("no successful Images run recorded an image digest for #{release_commit}") if images_lineages.empty?

      Core.section("Selecting the trusted image lineage")
      lineage = images_lineages.first
      source_digest = lineage.fetch("digest")
      source_ref = digest_ref(image_repository, source_digest)
      require_digest_ref!(source_ref, "source image")
      Core.note("Images run: #{lineage.fetch('run_id')}")
      Core.note("Candidate image: #{source_ref}")

      Core.section("Verifying candidate image lineage")
      Core.note("Release commit: #{release_commit}")
      source_index = registry.raw_manifest(source_ref)
      Core.die("source image #{source_ref} returned a manifest with another digest") unless index_digest(source_index) == source_digest
      source_platforms = platform_digests(source_index, "source image #{source_ref}")
      require_release_platforms!(source_platforms, "source image #{source_ref}")
      verify_provenance!(registry.provenance(source_ref), label: "source image #{source_ref}", release_commit: release_commit, repository: repository, images_run_id: lineage.fetch("run_id"))
      expected_line = expected_version_output(release_version, release_commit)
      probed_output = registry.version_output(digest_ref(image_repository, source_platforms.fetch("linux/amd64")), platform: "linux/amd64").chomp
      Core.die("source image #{source_ref} --version printed #{probed_output.inspect}, expected exactly #{expected_line.inspect}") unless probed_output == expected_line
      Core.success("candidate image lineage matches the release commit")

      Core.section("Checking planned promotion index")
      tags = normalize_tags(docker_tags)
      check_planned_index!(registry: registry, tags: tags, source_ref: source_ref, expected_digest: source_digest)
      Core.success("planned promotion index matches #{source_ref}")

      ensure_signature!(source_ref, identity_pattern: signing_identity_pattern(repository, release_tag), signer: signer, label: "release")

      Core.write_github_output(github_output, "digest", source_digest)
      Core.write_github_output(github_output, "image_ref", source_ref)
      Core.write_github_output(github_output, "signature_verified", "true")
    end

    # Runs the planned-index dry-run comparison against the commit's recorded index
    # without signing or writing any tags.
    def rehearse!(image_repository:, images_lineages:, docker_tags:, registry:)
      Core.die("no successful Images run recorded an image digest for rehearsal") if images_lineages.empty?

      Core.section("Rehearsing planned promotion index")
      lineage = images_lineages.first
      source_digest = lineage.fetch("digest")
      source_ref = digest_ref(image_repository, source_digest)
      require_digest_ref!(source_ref, "source image")
      Core.note("Images run: #{lineage.fetch('run_id')}")
      Core.note("Recorded index: #{source_ref}")

      check_planned_index!(registry: registry, tags: normalize_tags(docker_tags), source_ref: source_ref, expected_digest: source_digest)
      Core.success("planned promotion index matches #{source_ref}")
    end

    # Signs and verifies a merged main image index by digest for the Images workflow
    # identity. Idempotent per identity: skips signing if already verified for the
    # Images identity, otherwise signs and requires verification to pass.
    def sign_main!(image_repository:, digest:, repository:, signer: Cosign.new)
      image_ref = digest_ref(image_repository, digest)
      require_digest_ref!(image_ref, "merged image")
      ensure_signature!(
        image_ref,
        identity_pattern: images_signing_identity_pattern(repository),
        signer: signer,
        label: "Images"
      )
    end

    # Promotes a verified, release-signed candidate digest to the immutable X.Y.Z tag
    # and whichever floating aliases (X.Y, X, latest) this version owns. Ownership is
    # rechecked right before each floating alias write, and each alias is recovered
    # independently. Fails if X.Y.Z already points at a different digest.
    def promote!(image_repository:, source_ref:, release_version:, release_tag:, repository:, registry:, signer:, published_versions:, dry_run: false, github_output: nil)
      expected_digest = parse_source_digest!(source_ref, image_repository: image_repository)
      identity_pattern = signing_identity_pattern(repository, release_tag)
      verify_release_signature!(source_ref, identity_pattern: identity_pattern, signer: signer)

      Core.section(dry_run ? "Dry-run promoting release tags" : "Promoting release tags")
      version_tag = "#{image_repository}:#{release_version}"
      promote_version_tag!(
        registry: registry,
        version_tag: version_tag,
        image_repository: image_repository,
        source_ref: source_ref,
        expected_digest: expected_digest,
        dry_run: dry_run
      )

      floating_alias_specs(image_repository, release_version).each do |spec|
        promote_floating_tag!(
          registry: registry,
          alias_tag: spec[:tag],
          scope: spec[:scope],
          release_version: release_version,
          published_versions: published_versions,
          source_ref: source_ref,
          expected_digest: expected_digest,
          dry_run: dry_run
        )
      end

      verify_release_signature!(source_ref, identity_pattern: identity_pattern, signer: signer)
      Core.write_github_output(github_output, "digest", expected_digest)
      Core.write_github_output(github_output, "signature_verified", "true")
    end

    # Verifies that X.Y.Z and every floating alias currently owned by release_version
    # resolve to the recorded digest.
    def verify_published!(image_repository:, source_ref:, release_version:, registry:, published_versions:)
      expected_digest = parse_source_digest!(source_ref, image_repository: image_repository)
      Core.section("Verifying published Docker tags for #{release_version}")

      version_tag = "#{image_repository}:#{release_version}"
      Core.die("#{version_tag} does not exist on Docker Hub") unless registry.tag_exists?(version_tag)
      actual_version_digest = index_digest(registry.raw_manifest(version_tag))
      Core.die("#{version_tag} points at #{image_repository}@#{actual_version_digest}, expected #{source_ref}") unless actual_version_digest == expected_digest
      Core.note("#{version_tag} matches #{source_ref}")

      versions = published_versions.call
      floating_alias_specs(image_repository, release_version).each do |spec|
        unless owns_alias?(release_version, spec[:scope], versions)
          Core.skipped("#{spec[:tag]} is owned by a newer published release")
          next
        end

        Core.die("#{spec[:tag]} does not exist on Docker Hub") unless registry.tag_exists?(spec[:tag])
        actual_digest = index_digest(registry.raw_manifest(spec[:tag]))
        if actual_digest != expected_digest
          unless owns_alias?(release_version, spec[:scope], published_versions.call)
            Core.skipped("#{spec[:tag]} moved to a newer published release")
            next
          end
          Core.die("#{spec[:tag]} points at #{image_repository}@#{actual_digest}, expected #{source_ref}")
        end
        Core.note("#{spec[:tag]} matches #{source_ref}")
      end

      Core.success("published Docker tags match #{source_ref}")
    end

    # Lists all published, non-draft, non-prerelease stable versions from GitHub Releases.
    def published_stable_versions(repository)
      output = Shell.capture!("gh", "api", "--paginate", "repos/#{repository}/releases?per_page=100", "--jq", ".[]")
      output.lines.map(&:strip).reject(&:empty?).filter_map do |line|
        release = JSON.parse(line)
        next if release["draft"] || release["prerelease"]

        tag = release["tag_name"].to_s
        next unless ReleaseMetadata.stable_tag?(tag)

        ReleaseMetadata.version_from_tag(tag)
      end.uniq
    rescue Error => error
      Core.die("failed to list published releases for #{repository}: #{error.message.delete_prefix('error: ')}")
    end

    def promote_version_tag!(registry:, version_tag:, image_repository:, source_ref:, expected_digest:, dry_run:)
      if registry.tag_exists?(version_tag)
        existing_digest = index_digest(registry.raw_manifest(version_tag))
        unless existing_digest == expected_digest
          Core.die("#{version_tag} already points at #{image_repository}@#{existing_digest}, expected #{source_ref}")
        end

        Core.skipped("#{version_tag} already points at #{source_ref}")
        return
      end

      check_planned_index!(registry: registry, tags: [version_tag], source_ref: source_ref, expected_digest: expected_digest)
      if dry_run
        Core.note("Dry run: would promote #{version_tag} to #{source_ref}")
        return
      end

      registry.create_index(tags: [version_tag], source: source_ref)
      actual_digest = index_digest(registry.raw_manifest(version_tag))
      Core.die("#{version_tag} resolved to #{actual_digest} after promotion, expected #{expected_digest}") unless actual_digest == expected_digest
      Core.success("promoted #{version_tag} to #{source_ref}")
    end

    def promote_floating_tag!(registry:, alias_tag:, scope:, release_version:, published_versions:, source_ref:, expected_digest:, dry_run:)
      unless owns_alias?(release_version, scope, published_versions.call)
        Core.skipped("#{alias_tag} is owned by a newer published release")
        return
      end

      if registry.tag_exists?(alias_tag)
        existing_digest = index_digest(registry.raw_manifest(alias_tag))
        if existing_digest == expected_digest
          Core.skipped("#{alias_tag} already points at #{source_ref}")
          return
        end
      end

      check_planned_index!(registry: registry, tags: [alias_tag], source_ref: source_ref, expected_digest: expected_digest)
      if dry_run
        Core.note("Dry run: would promote #{alias_tag} to #{source_ref}")
        return
      end

      unless owns_alias?(release_version, scope, published_versions.call)
        Core.skipped("#{alias_tag} became owned by a newer published release before write")
        return
      end

      registry.create_index(tags: [alias_tag], source: source_ref)
      actual_digest = index_digest(registry.raw_manifest(alias_tag))
      Core.die("#{alias_tag} resolved to #{actual_digest} after promotion, expected #{expected_digest}") unless actual_digest == expected_digest
      Core.success("promoted #{alias_tag} to #{source_ref}")
    end

    def floating_alias_specs(image_repository, release_version)
      major, minor = release_version.split(".", 3)
      [
        { tag: "#{image_repository}:#{major}.#{minor}", scope: :minor },
        { tag: "#{image_repository}:#{major}", scope: :major },
        { tag: "#{image_repository}:latest", scope: :latest }
      ]
    end

    def owns_alias?(release_version, scope, published_versions)
      major, minor = release_version.split(".", 3)
      candidates = Array(published_versions).select { |version| ReleaseMetadata.stable_version?(version.to_s) }
      return false unless candidates.include?(release_version)

      in_scope = case scope
                 when :minor then candidates.select { |v| v.split(".", 3)[0, 2] == [major, minor] }
                 when :major then candidates.select { |v| v.split(".", 3).first == major }
                 when :latest then candidates
                 else Core.die("unknown alias scope #{scope.inspect}")
                 end
      highest = in_scope.max_by { |v| Gem::Version.new(v) }
      highest == release_version
    end

    def check_planned_index!(registry:, tags:, source_ref:, expected_digest:)
      # `docker buildx imagetools create --dry-run` prints the planned index with a
      # single trailing newline; strip only that line ending before hashing.
      planned = index_digest(registry.planned_index(tags: tags, source: source_ref).sub(/\r?\n\z/, ""))
      return if planned == expected_digest

      Core.die("promotion would publish another index than #{source_ref} (#{planned}); #{tags.join(', ')} not written")
    end

    def normalize_tags(docker_tags)
      return docker_tags.reject(&:empty?) if docker_tags.is_a?(Array)

      docker_tags.to_s.lines(chomp: true).reject(&:empty?)
    end

    def parse_source_digest!(source_ref, image_repository:)
      match = source_ref.to_s.match(DIGEST_REF)
      Core.die("source image #{source_ref} must be pinned by sha256 digest") if match.nil?
      Core.die("source image #{source_ref} does not belong to #{image_repository}") unless match[:repository] == image_repository

      match[:digest]
    end

    # The exact `runewarp --version` line an image built from release_commit prints.
    # Stable builds print only the version; -dev builds append the baked-in short commit.
    # The release commit itself is bound by the provenance check, not by this probe.
    def expected_version_output(release_version, release_commit)
      return "runewarp #{release_version}" unless release_version.end_with?("-dev")

      "runewarp #{release_version} (#{ReleaseMetadata.main_commit_tag(release_commit)})"
    end

    # Idempotent per identity: if the expected workflow identity does not yet verify
    # (whether the digest is unsigned or another workflow signed it), sign and then
    # require verification for that identity.
    def ensure_signature!(image_ref, identity_pattern:, signer:, label:)
      Core.section("Verifying #{label} signature")
      Core.note("Expected identity: #{identity_pattern}")

      if signer.verified?(image_ref, identity_pattern: identity_pattern)
        Core.skipped("#{image_ref} is already signed by the #{label} workflow")
      else
        Core.note("#{label.capitalize} workflow signature not yet verified; signing")
        signer.sign(image_ref)
        Core.die("signature for #{image_ref} did not verify after signing") unless verified_after_signing?(signer, image_ref, identity_pattern)
      end

      Core.success("#{label} signature is verified")
    end

    POST_SIGN_VERIFY_DELAYS = [5, 10, 20, 30].freeze

    # Docker Hub's referrers index can lag a just-pushed signature bundle, so a
    # fresh signature is re-verified a few times before it counts as missing.
    def verified_after_signing?(signer, image_ref, identity_pattern)
      return true if signer.verified?(image_ref, identity_pattern: identity_pattern)

      post_sign_verify_delays.each do |delay|
        Core.note("Signature not visible yet; re-verifying in #{delay}s")
        sleep(delay)
        return true if signer.verified?(image_ref, identity_pattern: identity_pattern)
      end
      false
    end

    def post_sign_verify_delays
      raw = ENV["RUNEWARP_POST_SIGN_VERIFY_DELAYS"]
      return POST_SIGN_VERIFY_DELAYS if raw.nil? || raw.empty?

      raw.split(",").map { |value| Integer(value, 10) }
    end

    def verify_release_signature!(release_ref, identity_pattern:, signer:)
      Core.section("Verifying release signature")
      Core.note("Expected identity: #{identity_pattern}")

      Core.die("#{release_ref} has no signature that verifies for the release workflow identity") unless signer.verified?(release_ref, identity_pattern: identity_pattern)

      Core.success("release signature is verified")
    end

    # Keyless signatures from this repository's Release workflow run on the release tag.
    def signing_identity_pattern(repository, release_tag)
      workflow = Regexp.escape("https://github.com/#{repository}/.github/workflows/release.yml")
      "^#{workflow}@refs/tags/#{Regexp.escape(release_tag)}$"
    end

    # Keyless signatures from this repository's Images workflow run on main.
    def images_signing_identity_pattern(repository)
      workflow = Regexp.escape("https://github.com/#{repository}/.github/workflows/images.yml")
      "^#{workflow}@refs/heads/main$"
    end

    # Checks the BuildKit provenance of every release platform: built from the release
    # commit by the trusted Images run. Provenance is unsigned registry metadata, so it
    # is a consistency check; the digest itself is bound to the run by the gate.
    def verify_provenance!(provenance_json, label:, release_commit:, repository:, images_run_id:)
      provenance = JSON.parse(provenance_json)
      Core.die("#{label} has no per-platform provenance") unless provenance.is_a?(Hash)

      RELEASE_PLATFORMS.each do |platform|
        predicate = provenance.dig(platform, "SLSA")
        Core.die("#{label} has no #{platform} provenance") unless predicate.is_a?(Hash)

        build_commit = predicate.dig("invocation", "parameters", "args", BUILD_COMMIT_ARG) ||
          predicate.dig("buildDefinition", "externalParameters", "request", "args", BUILD_COMMIT_ARG)
        Core.die("#{label} #{platform} provenance was built from commit #{build_commit.inspect}, expected #{release_commit}") unless build_commit == release_commit

        builder_id = predicate.dig("builder", "id") || predicate.dig("runDetails", "builder", "id")
        run_id = builder_id.to_s[%r{\Ahttps://github\.com/#{Regexp.escape(repository)}/actions/runs/(\d+)(?:/attempts/\d+)?\z}, 1]
        Core.die("#{label} #{platform} provenance builder #{builder_id.inspect} is not the trusted Images run #{images_run_id}") unless run_id == images_run_id.to_s
      end
    rescue JSON::ParserError
      Core.die("#{label} provenance is not valid JSON")
    end

    def index_digest(raw_index)
      "sha256:#{Digest::SHA256.hexdigest(raw_index)}"
    end

    def digest_ref(image_repository, digest)
      "#{image_repository}@#{digest}"
    end

    def require_digest_ref!(image_ref, label)
      Core.die("#{label} #{image_ref} must be pinned by sha256 digest") unless image_ref.match?(DIGEST_REF)
    end

    # Maps each image manifest's platform to its digest, skipping BuildKit attestation
    # manifests. Fails on a malformed index or a platform listed twice.
    def platform_digests(raw_index, label)
      index = JSON.parse(raw_index)
      manifests = index["manifests"]
      Core.die("#{label} is not an image index") unless manifests.is_a?(Array)

      manifests.each_with_object({}) do |manifest, digests|
        next if manifest.dig("annotations", "vnd.docker.reference.type") == ATTESTATION_TYPE

        platform = platform_key(manifest["platform"])
        Core.die("#{label} lists an image manifest without a platform") if platform.nil?
        Core.die("#{label} lists #{platform} more than once") if digests.key?(platform)

        digests[platform] = manifest["digest"]
      end
    rescue JSON::ParserError
      Core.die("#{label} is not valid JSON")
    end

    # Every manifest digest the index lists, attestation manifests included.
    def manifest_digests(raw_index, label)
      manifests = JSON.parse(raw_index)["manifests"]
      Core.die("#{label} is not an image index") unless manifests.is_a?(Array)

      manifests.map { |manifest| manifest["digest"] }
    rescue JSON::ParserError
      Core.die("#{label} is not valid JSON")
    end

    def require_release_platforms!(digests, label)
      return if digests.keys.sort == RELEASE_PLATFORMS

      Core.die("#{label} must contain exactly #{RELEASE_PLATFORMS.join(' and ')}, found #{digests.keys.sort.join(', ')}")
    end

    def platform_key(platform)
      return nil unless platform.is_a?(Hash) && platform["os"] && platform["architecture"]

      key = "#{platform['os']}/#{platform['architecture']}"
      variant = platform["variant"]
      key += "/#{variant}" unless variant.nil? || variant.empty? || (platform["architecture"] == "arm64" && variant == "v8")
      key
    end
  end
end
