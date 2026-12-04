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

    module_function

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
