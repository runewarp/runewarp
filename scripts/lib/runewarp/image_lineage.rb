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

    IMAGES_WORKFLOW_PATH = ".github/workflows/images.yml"
    IMAGES_WORKFLOW_EVENT = "workflow_run"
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

      def create_index(tags:, source:)
        Shell.run!("docker", "buildx", "imagetools", "create", *tags.flat_map { |tag| ["-t", tag] }, source)
      end

      def probe_version!(image_ref, platform:, expected_text:)
        DistributionChecks.validate_docker_registry_image(
          image_ref: image_ref,
          expected_version: nil,
          expected_text: expected_text,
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

      # True when any keyless signature verifies, whoever made it.
      def signed?(image_ref)
        Shell.successful?("cosign", "verify", "--certificate-identity-regexp", ".*", "--certificate-oidc-issuer-regexp", ".*", image_ref)
      end

      def sign(image_ref)
        Shell.run!("cosign", "sign", "--yes", image_ref)
      end
    end

    class GitHub
      def initialize(repository:, token:)
        @repository = repository
        @token = token
      end

      def workflow_run(run_id)
        WorkflowHelpers.workflow_run(repository: @repository, run_id: run_id, token: @token)
      end
    end

    module_function

    # Promotes the trusted commit-tag lineage to the stable Docker tags and leaves the
    # released index signed by the release workflow. Every run, first or recovery,
    # verifies the source lineage by digest, checks that the version tag holds exactly
    # the verified image manifests, verifies provenance, signs only when no signature
    # from the release workflow exists, and finishes by verifying that signature.
    def release!(image_repository:, source_image_ref:, primary_image_ref:, docker_tags:, release_commit:, release_tag:, repository:, registry:, signer:, github:, github_output:)
      Core.section("Verifying source image lineage")
      Core.note("Source image: #{source_image_ref}")
      Core.note("Release commit: #{release_commit}")
      source_index = registry.raw_manifest(source_image_ref)
      source_ref = digest_ref(image_repository, index_digest(source_index))
      Core.note("Source digest: #{source_ref}")
      source_platforms = platform_digests(source_index, "source image #{source_ref}")
      require_release_platforms!(source_platforms, "source image #{source_ref}")
      verify_provenance!(registry.provenance(source_ref), label: "source image #{source_ref}", release_commit: release_commit, repository: repository, github: github)
      registry.probe_version!(
        digest_ref(image_repository, source_platforms.fetch("linux/amd64")),
        platform: "linux/amd64",
        expected_text: ReleaseMetadata.main_commit_tag(release_commit)
      )
      Core.success("source image lineage matches the release commit")

      Core.section("Promoting release tags")
      if registry.tag_exists?(primary_image_ref)
        Core.skipped("#{primary_image_ref} already exists; validating it instead of promoting again")
      else
        registry.create_index(tags: docker_tags.lines(chomp: true).reject(&:empty?), source: source_ref)
        Core.success("promoted #{source_ref}")
      end

      release_index = registry.raw_manifest(primary_image_ref)
      release_ref = digest_ref(image_repository, index_digest(release_index))
      Core.note("Release digest: #{release_ref}")
      unless platform_digests(release_index, "release image #{primary_image_ref}") == source_platforms
        Core.die("#{primary_image_ref} does not contain the verified source image digests; treat #{release_tag} as spent")
      end
      verify_provenance!(registry.provenance(release_ref), label: "release image #{release_ref}", release_commit: release_commit, repository: repository, github: github)
      Core.success("release image content matches the verified source lineage")

      ensure_release_signature!(release_ref, identity_pattern: signing_identity_pattern(repository, release_tag), signer: signer)

      Core.write_github_output(github_output, "digest", release_ref.split("@", 2).last)
      Core.write_github_output(github_output, "signature_verified", "true")
    end

    def ensure_release_signature!(release_ref, identity_pattern:, signer:)
      Core.section("Verifying release signature")
      Core.note("Expected identity: #{identity_pattern}")

      if signer.verified?(release_ref, identity_pattern: identity_pattern)
        Core.skipped("#{release_ref} is already signed by the release workflow")
      else
        Core.die("#{release_ref} is signed, but not by the expected release workflow identity") if signer.signed?(release_ref)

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
    # commit, by a successful run of this repository's Images workflow for that commit.
    def verify_provenance!(provenance_json, label:, release_commit:, repository:, github:)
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
        Core.die("#{label} #{platform} provenance builder #{builder_id.inspect} is not a #{repository} workflow run") if run_id.nil?

        run = github.workflow_run(run_id)
        trusted = run["conclusion"] == "success" &&
          WorkflowHelpers.expected_workflow_run?(run, repository: repository, commit_sha: release_commit, workflow_path: IMAGES_WORKFLOW_PATH, workflow_event: IMAGES_WORKFLOW_EVENT)
        Core.die("#{label} #{platform} provenance builder run #{run_id} is not a successful #{IMAGES_WORKFLOW_PATH} run for commit #{release_commit}") unless trusted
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
