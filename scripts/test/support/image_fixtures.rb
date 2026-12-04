# frozen_string_literal: true

require "digest"
require "json"

# Builds registry payloads shaped like `docker buildx imagetools inspect` output for
# provenance-enabled builds: an OCI index whose image manifests each carry an
# attestation manifest.
module ImageFixtures
  IMAGE_REPOSITORY = "docker.io/runewarp/runewarp"
  RELEASE_COMMIT = "1234567890abcdef1234567890abcdef12345678"

  module_function

  def digest(seed)
    "sha256:#{Digest::SHA256.hexdigest(seed)}"
  end

  def image_index(platform_digests)
    manifests = platform_digests.flat_map do |platform, image_digest|
      os, architecture = platform.split("/")
      [
        {
          "mediaType" => "application/vnd.oci.image.manifest.v1+json",
          "digest" => image_digest,
          "size" => 1234,
          "platform" => { "architecture" => architecture, "os" => os }
        },
        {
          "mediaType" => "application/vnd.oci.image.manifest.v1+json",
          "digest" => digest("attestation-#{image_digest}"),
          "size" => 567,
          "annotations" => {
            "vnd.docker.reference.digest" => image_digest,
            "vnd.docker.reference.type" => "attestation-manifest"
          },
          "platform" => { "architecture" => "unknown", "os" => "unknown" }
        }
      ]
    end

    JSON.generate("schemaVersion" => 2, "mediaType" => "application/vnd.oci.image.index.v1+json", "manifests" => manifests)
  end

  def index_digest(raw)
    "sha256:#{Digest::SHA256.hexdigest(raw)}"
  end

  def slsa_v02(commit: RELEASE_COMMIT, run_id: 4242)
    {
      "builder" => { "id" => "https://github.com/runewarp/runewarp/actions/runs/#{run_id}" },
      "buildType" => "https://mobyproject.org/buildkit@v1",
      "invocation" => {
        "parameters" => {
          "frontend" => "dockerfile.v0",
          "args" => { "build-arg:RUNEWARP_BUILD_COMMIT" => commit }
        }
      }
    }
  end

  def provenance(platform_predicates)
    JSON.generate(platform_predicates.transform_values { |predicate| { "SLSA" => predicate } })
  end

  def images_run(id: 4242, commit: RELEASE_COMMIT, path: ".github/workflows/images.yml", conclusion: "success")
    {
      "id" => id,
      "path" => path,
      "event" => "workflow_run",
      "head_branch" => "main",
      "head_sha" => commit,
      "conclusion" => conclusion,
      "check_suite_id" => 77,
      "repository" => { "full_name" => "runewarp/runewarp" },
      "head_repository" => { "full_name" => "runewarp/runewarp" }
    }
  end
end
