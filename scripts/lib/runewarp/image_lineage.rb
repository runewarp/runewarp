# frozen_string_literal: true

require "digest"
require "json"

module Runewarp
  # Reads and checks the trusted image lineage by digest: OCI index contents and the
  # per-architecture image digests inside them.
  module ImageLineage
    RELEASE_PLATFORMS = %w[linux/amd64 linux/arm64].freeze
    DIGEST_REF = /\A(?<repository>[^@\s]+)@(?<digest>sha256:[0-9a-f]{64})\z/
    ATTESTATION_TYPE = "attestation-manifest"

    BUILD_COMMIT_ARG = "build-arg:RUNEWARP_BUILD_COMMIT"
    SIGNING_ISSUER = "https://token.actions.githubusercontent.com"

    # Production adapters for release!. Tests pass in-memory doubles with the same methods.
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
      # Cosign v2 stores an image's signatures at this tag beside it.
      def self.signature_tag_ref(image_ref)
        match = image_ref.match(DIGEST_REF)
        Core.die("#{image_ref} must be pinned by sha256 digest") if match.nil?

        "#{match[:repository]}:#{match[:digest].sub(':', '-')}.sig"
      end

      # True or false only on a definite Docker Hub answer; any other answer fails.
      def signature_present?(image_ref)
        Registry.new.tag_exists?(self.class.signature_tag_ref(image_ref))
      end

      def verified?(image_ref, identity_pattern:)
        Shell.successful?("cosign", "verify", "--certificate-identity-regexp", identity_pattern, "--certificate-oidc-issuer", SIGNING_ISSUER, image_ref)
      end

      def sign(image_ref)
        Shell.run!("cosign", "sign", "--yes", image_ref)
      end
    end

    module_function

    # Promotes an index digest that a trusted Images run recorded to the stable Docker
    # tags and leaves it signed by the release workflow. images_lineages lists the
    # successful Images runs for the release commit, newest first, each with the digest
    # it recorded. A first release promotes the newest; a recovery run requires the
    # existing version tag to be exactly one of them. Either way the lineage is verified
    # before promotion or signing, the version tag must end up at that exact digest,
    # signing happens only when the registry confirms there is no signature, and the run
    # finishes by verifying the release workflow's signature.
    def release!(image_repository:, images_lineages:, primary_image_ref:, docker_tags:, release_commit:, release_version:, release_tag:, repository:, registry:, signer:, github_output:)
      Core.die("no successful Images run recorded an image digest for #{release_commit}") if images_lineages.empty?

      Core.section("Selecting the trusted image lineage")
      existing_ref = nil
      if registry.tag_exists?(primary_image_ref)
        existing_ref = digest_ref(image_repository, index_digest(registry.raw_manifest(primary_image_ref)))
        Core.note("#{primary_image_ref} already exists at #{existing_ref}")
        lineage = recorded_lineage!(images_lineages, existing_ref, primary_image_ref, release_commit, release_tag)
      else
        lineage = images_lineages.first
      end
      source_ref = digest_ref(image_repository, lineage.fetch("digest"))
      require_digest_ref!(source_ref, "source image")
      Core.note("Images run: #{lineage.fetch('run_id')}")
      Core.note("Source image: #{source_ref}")

      Core.section("Verifying source image lineage")
      Core.note("Release commit: #{release_commit}")
      source_index = registry.raw_manifest(source_ref)
      Core.die("source image #{source_ref} returned a manifest with another digest") unless index_digest(source_index) == lineage.fetch("digest")
      source_platforms = platform_digests(source_index, "source image #{source_ref}")
      require_release_platforms!(source_platforms, "source image #{source_ref}")
      verify_provenance!(registry.provenance(source_ref), label: "source image #{source_ref}", release_commit: release_commit, repository: repository, images_run_id: lineage.fetch("run_id"))
      expected_line = expected_version_output(release_version, release_commit)
      probed_output = registry.version_output(digest_ref(image_repository, source_platforms.fetch("linux/amd64")), platform: "linux/amd64").chomp
      Core.die("source image #{source_ref} --version printed #{probed_output.inspect}, expected exactly #{expected_line.inspect}") unless probed_output == expected_line
      Core.success("source image lineage matches the release commit")

      Core.section("Promoting release tags")
      if existing_ref
        Core.skipped("#{primary_image_ref} already holds the verified index; not promoting again")
      else
        tags = docker_tags.lines(chomp: true).reject(&:empty?)
        # `docker buildx imagetools create --dry-run` prints the planned index with a
        # single trailing newline; strip only that line ending before hashing.
        planned = index_digest(registry.planned_index(tags: tags, source: source_ref).sub(/\r?\n\z/, ""))
        Core.die("promotion would publish another index than #{source_ref} (#{planned}); no tags were changed") unless planned == lineage.fetch("digest")

        registry.create_index(tags: tags, source: source_ref)
        promoted_ref = digest_ref(image_repository, index_digest(registry.raw_manifest(primary_image_ref)))
        recorded_lineage!([lineage], promoted_ref, primary_image_ref, release_commit, release_tag)
        Core.success("promoted #{source_ref}")
      end

      ensure_release_signature!(source_ref, identity_pattern: signing_identity_pattern(repository, release_tag), signer: signer)

      Core.write_github_output(github_output, "digest", lineage.fetch("digest"))
      Core.write_github_output(github_output, "signature_verified", "true")
    end

    # The exact `runewarp --version` line an image built from release_commit prints.
    # Stable builds print only the version; -dev builds append the baked-in short commit.
    # The release commit itself is bound by the provenance check, not by this probe.
    def expected_version_output(release_version, release_commit)
      return "runewarp #{release_version}" unless release_version.end_with?("-dev")

      "runewarp #{release_version} (#{ReleaseMetadata.main_commit_tag(release_commit)})"
    end

    def recorded_lineage!(images_lineages, release_ref, primary_image_ref, release_commit, release_tag)
      digest = release_ref.split("@", 2).last
      lineage = images_lineages.find { |candidate| candidate["digest"] == digest }
      return lineage if lineage

      Core.die("#{primary_image_ref} is #{release_ref}, which no successful Images run for #{release_commit} recorded; treat #{release_tag} as spent")
    end

    def ensure_release_signature!(release_ref, identity_pattern:, signer:)
      Core.section("Verifying release signature")
      Core.note("Expected identity: #{identity_pattern}")

      if signer.signature_present?(release_ref)
        Core.die("#{release_ref} has a signature that does not verify for the release workflow identity") unless signer.verified?(release_ref, identity_pattern: identity_pattern)

        Core.skipped("#{release_ref} is already signed by the release workflow")
      else
        Core.note("No signature found; signing")
        signer.sign(release_ref)
        Core.die("signature for #{release_ref} did not verify after signing") unless signer.verified?(release_ref, identity_pattern: identity_pattern)
      end

      Core.success("release signature is verified")
    end

    # Keyless signatures from this repository's Release workflow, run from the release
    # tag or, for manual runs, from main.
    def signing_identity_pattern(repository, release_tag)
      workflow = Regexp.escape("https://github.com/#{repository}/.github/workflows/release.yml")
      "^#{workflow}@refs/(heads/main|tags/#{Regexp.escape(release_tag)})$"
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
