# frozen_string_literal: true

require_relative "support/test_helper"
require_relative "support/image_fixtures"
require_relative "../lib/runewarp"

class ImageLineageTest < Minitest::Test
  REPOSITORY = ImageFixtures::IMAGE_REPOSITORY
  COMMIT = ImageFixtures::RELEASE_COMMIT
  SOURCE_TAG_REF = "#{REPOSITORY}:1234567890ab".freeze
  PRIMARY_REF = "#{REPOSITORY}:0.3.0".freeze
  DOCKER_TAGS = ["#{REPOSITORY}:0.3.0", "#{REPOSITORY}:0.3", "#{REPOSITORY}:0", "#{REPOSITORY}:latest"].freeze
  TAG_IDENTITY = "https://github.com/runewarp/runewarp/.github/workflows/release.yml@refs/tags/v0.3.0"
  AMD64_IMAGE = ImageFixtures.digest("amd64-image")
  ARM64_IMAGE = ImageFixtures.digest("arm64-image")

  # An in-memory registry: tags point at raw manifests, and digest refs resolve any raw
  # manifest pushed so far.
  class FakeRegistry
    attr_reader :created, :probes

    def initialize
      @tags = {}
      @manifests = {}
      @provenance = {}
      @created = []
      @probes = []
    end

    def push(tag_ref, raw, provenance:)
      digest = ImageFixtures.index_digest(raw)
      @manifests[digest] = raw
      @provenance[digest] = provenance
      @tags[tag_ref] = raw unless tag_ref.nil?
      digest
    end

    def tag_exists?(image_ref)
      @tags.key?(image_ref)
    end

    def raw_manifest(image_ref)
      repository, digest = image_ref.split("@", 2)
      return @manifests.fetch(digest) if digest && repository == REPOSITORY

      @tags.fetch(image_ref) { raise Runewarp::Error, "error: #{image_ref} not found" }
    end

    def provenance(image_ref)
      @provenance.fetch(image_ref.split("@", 2).last)
    end

    # Simulates a registry copy that re-serializes the index, giving it a new digest.
    def reserialize_on_create!
      @reserialize_on_create = true
    end

    def created_index(source)
      raw = raw_manifest(source)
      @reserialize_on_create ? JSON.pretty_generate(JSON.parse(raw)) : raw
    end

    attr_writer :planned_index_suffix

    # Matches `docker buildx imagetools create --dry-run`, which prints a trailing newline.
    def planned_index(tags:, source:)
      "#{created_index(source)}#{@planned_index_suffix || "\n"}"
    end

    def create_index(tags:, source:)
      @created << [tags, source]
      raw = created_index(source)
      tags.each { |tag| @tags[tag] = raw }
    end

    # What the probed image prints for --version.
    attr_writer :version_line

    def version_output(image_ref, platform:)
      @probes << [image_ref, platform]
      @version_line || "runewarp 0.3.0\n"
    end
  end

  class FakeSigner
    attr_reader :signed

    def initialize(identity: TAG_IDENTITY)
      @identity = identity
      @signatures = Hash.new { |hash, key| hash[key] = [] }
      @signed = []
      @interrupt_next_sign = false
    end

    def interrupt_next_sign!
      @interrupt_next_sign = true
    end

    def add_signature(image_ref, identity)
      @signatures[image_ref] << identity
    end

    def fail_signature_lookup!
      @fail_signature_lookup = true
    end

    def verified?(image_ref, identity_pattern:)
      @signatures[image_ref].any? { |identity| identity.match?(Regexp.new(identity_pattern)) }
    end

    def signature_present?(image_ref)
      raise Runewarp::Error, "error: unexpected Docker Hub tag lookup status" if @fail_signature_lookup

      @signatures[image_ref].any?
    end

    def sign(image_ref)
      if @interrupt_next_sign
        @interrupt_next_sign = false
        raise Interrupt
      end

      @signed << image_ref
      add_signature(image_ref, @identity)
    end
  end

  def setup
    @registry = FakeRegistry.new
    @signer = FakeSigner.new
    @source_index = ImageFixtures.image_index("linux/amd64" => AMD64_IMAGE, "linux/arm64" => ARM64_IMAGE)
    @source_digest = @registry.push(SOURCE_TAG_REF, @source_index, provenance: authentic_provenance)
  end

  def authentic_provenance(**overrides)
    ImageFixtures.provenance(
      "linux/amd64" => ImageFixtures.slsa_v02(**overrides),
      "linux/arm64" => ImageFixtures.slsa_v02(**overrides)
    )
  end

  # Re-pushes the source tag with new provenance. The added space gives the index a new
  # digest, the way a rebuilt image would get one.
  def repush_source(provenance)
    @source_digest = @registry.push(SOURCE_TAG_REF, @source_index.sub("}]}", "} ]}"), provenance: provenance)
  end

  def release_digest_ref
    "#{REPOSITORY}@#{@source_digest}"
  end

  def release!(output_path)
    Runewarp::ImageLineage.release!(
      image_repository: REPOSITORY,
      images_lineages: @lineages || [{ "run_id" => "4242", "digest" => @source_digest }],
      primary_image_ref: PRIMARY_REF,
      docker_tags: DOCKER_TAGS.join("\n"),
      release_commit: COMMIT,
      release_version: @release_version || "0.3.0",
      release_tag: "v0.3.0",
      repository: "runewarp/runewarp",
      registry: @registry,
      signer: @signer,
      github_output: output_path
    )
  end

  def with_output
    Dir.mktmpdir do |temp_dir|
      yield File.join(temp_dir, "github-output")
    end
  end

  def test_index_digest_is_the_sha256_of_the_raw_manifest_bytes
    assert_equal("sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a", Runewarp::ImageLineage.index_digest("{}"))
  end

  def test_first_release_promotes_the_verified_source_digest_and_signs_it
    with_output do |output_path|
      release!(output_path)

      assert_equal([[DOCKER_TAGS, release_digest_ref]], @registry.created)
      assert_equal([["#{REPOSITORY}@#{AMD64_IMAGE}", "linux/amd64"]], @registry.probes)
      assert_equal([release_digest_ref], @signer.signed)
      assert_file_has_line(output_path, "digest=#{@source_digest}")
      assert_file_has_line(output_path, "signature_verified=true")
    end
  end

  def test_dev_release_promotes_an_image_reporting_the_baked_in_release_commit
    @release_version = "0.3.0-dev"
    @registry.version_line = "runewarp 0.3.0-dev (1234567890ab)\n"

    with_output do |output_path|
      release!(output_path)

      assert_equal([[DOCKER_TAGS, release_digest_ref]], @registry.created)
      assert_equal([release_digest_ref], @signer.signed)
    end
  end

  def test_stable_release_is_not_promoted_when_the_image_reports_another_version
    assert_version_line_rejected("runewarp 0.3.1\n")
  end

  def test_stable_release_is_not_promoted_when_the_image_reports_a_dev_build_of_the_version
    assert_version_line_rejected("runewarp 0.3.0-dev (1234567890ab)\n")
  end

  def test_dev_release_is_not_promoted_when_the_image_reports_another_commit
    @release_version = "0.3.0-dev"
    assert_version_line_rejected("runewarp 0.3.0-dev (ffffffffffff)\n")
  end

  def assert_version_line_rejected(version_line)
    @registry.version_line = version_line

    with_output do |output_path|
      error = assert_raises(Runewarp::Error) { release!(output_path) }

      assert_includes(error.message, "expected exactly")
      assert_empty(@registry.created)
      assert_empty(@signer.signed)
    end
  end

  def test_interrupted_signing_is_repaired_by_a_recovery_run
    @signer.interrupt_next_sign!

    with_output do |output_path|
      assert_raises(Interrupt) { release!(output_path) }

      assert(@registry.tag_exists?(PRIMARY_REF), "the interrupted run promoted the version tag")
      assert_empty(@signer.signed)
      refute(File.exist?(output_path) && File.read(output_path).include?("signature_verified"))
    end

    with_output do |output_path|
      release!(output_path)

      assert_equal(1, @registry.created.length, "the recovery run must not promote again")
      assert_equal([release_digest_ref], @signer.signed)
      assert_file_has_line(output_path, "digest=#{@source_digest}")
      assert_file_has_line(output_path, "signature_verified=true")
    end
  end

  def test_existing_release_signed_by_the_release_workflow_is_left_as_is
    @registry.push(PRIMARY_REF, @source_index, provenance: authentic_provenance)
    @signer.add_signature(release_digest_ref, "https://github.com/runewarp/runewarp/.github/workflows/release.yml@refs/heads/main")

    with_output do |output_path|
      release!(output_path)

      assert_empty(@registry.created)
      assert_empty(@signer.signed)
      assert_file_has_line(output_path, "signature_verified=true")
    end
  end

  def test_existing_release_with_different_content_fails
    other_index = ImageFixtures.image_index("linux/amd64" => AMD64_IMAGE, "linux/arm64" => ImageFixtures.digest("other-arm64-image"))
    @registry.push(PRIMARY_REF, other_index, provenance: authentic_provenance)

    with_output do |output_path|
      error = assert_raises(Runewarp::Error) { release!(output_path) }

      assert_includes(error.message, "#{PRIMARY_REF} is #{REPOSITORY}@#{ImageFixtures.index_digest(other_index)}, which no successful Images run for #{COMMIT} recorded")
      assert_empty(@signer.signed)
    end
  end

  def test_existing_release_with_the_same_images_but_another_index_fails
    other_attestations = JSON.generate(JSON.parse(@source_index).merge("annotations" => { "org.example" => "other" }))
    @registry.push(PRIMARY_REF, other_attestations, provenance: authentic_provenance)

    with_output do |output_path|
      error = assert_raises(Runewarp::Error) { release!(output_path) }

      assert_includes(error.message, "which no successful Images run for #{COMMIT} recorded")
      assert_empty(@signer.signed)
    end
  end

  def test_recovery_validates_against_the_recording_run_when_a_newer_images_run_exists
    @registry.push(PRIMARY_REF, @source_index, provenance: authentic_provenance)
    rebuilt = ImageFixtures.image_index("linux/amd64" => ImageFixtures.digest("rebuilt-amd64"), "linux/arm64" => ImageFixtures.digest("rebuilt-arm64"))
    rebuilt_digest = @registry.push(SOURCE_TAG_REF, rebuilt, provenance: authentic_provenance(run_id: 5000))
    @lineages = [{ "run_id" => "5000", "digest" => rebuilt_digest }, { "run_id" => "4242", "digest" => @source_digest }]

    with_output do |output_path|
      release!(output_path)

      assert_empty(@registry.created)
      assert_equal([release_digest_ref], @signer.signed)
      assert_file_has_line(output_path, "digest=#{@source_digest}")
    end
  end

  def test_promotion_that_would_change_the_index_digest_stops_before_tagging
    @registry.reserialize_on_create!

    with_output do |output_path|
      error = assert_raises(Runewarp::Error) { release!(output_path) }

      assert_includes(error.message, "promotion would publish another index than #{release_digest_ref}")
      DOCKER_TAGS.each { |tag| refute(@registry.tag_exists?(tag)) }
      refute(@signer.signature_present?(release_digest_ref))
    end
  end

  def test_promotion_tolerates_crlf_line_ending_from_dry_run
    @registry.planned_index_suffix = "\r\n"

    with_output do |output_path|
      release!(output_path)

      DOCKER_TAGS.each do |tag|
        assert_equal(@source_digest, Runewarp::ImageLineage.index_digest(@registry.raw_manifest(tag)))
      end
      assert(@signer.verified?(release_digest_ref, identity_pattern: Runewarp::ImageLineage.signing_identity_pattern("runewarp/runewarp", "v0.3.0")))
      assert_file_has_line(output_path, "digest=#{@source_digest}")
      assert_file_has_line(output_path, "signature_verified=true")
    end
  end

  def test_promotion_rejects_extra_trailing_newline_from_dry_run
    @registry.planned_index_suffix = "\n\n"

    with_output do |output_path|
      error = assert_raises(Runewarp::Error) { release!(output_path) }

      assert_includes(error.message, "promotion would publish another index than #{release_digest_ref}")
      DOCKER_TAGS.each { |tag| refute(@registry.tag_exists?(tag)) }
      refute(@signer.signature_present?(release_digest_ref))
    end
  end

  def test_existing_release_signed_by_another_identity_fails
    @registry.push(PRIMARY_REF, @source_index, provenance: authentic_provenance)
    @signer.add_signature(release_digest_ref, "https://github.com/someone/fork/.github/workflows/release.yml@refs/tags/v0.3.0")

    with_output do |output_path|
      error = assert_raises(Runewarp::Error) { release!(output_path) }

      assert_includes(error.message, "has a signature that does not verify for the release workflow identity")
      assert_empty(@signer.signed)
    end
  end

  def test_signature_lookup_failure_does_not_sign
    @registry.push(PRIMARY_REF, @source_index, provenance: authentic_provenance)
    @signer.fail_signature_lookup!

    with_output do |output_path|
      assert_raises(Runewarp::Error) { release!(output_path) }

      assert_empty(@signer.signed)
    end
  end

  def test_source_built_from_another_commit_is_not_promoted
    repush_source(authentic_provenance(commit: "f" * 40))

    with_output do |output_path|
      error = assert_raises(Runewarp::Error) { release!(output_path) }

      assert_includes(error.message, "linux/amd64 provenance was built from commit \"#{'f' * 40}\", expected #{COMMIT}")
      assert_empty(@registry.created)
    end
  end

  def test_source_built_outside_the_trusted_images_run_is_not_promoted
    repush_source(authentic_provenance(run_id: 9999))

    with_output do |output_path|
      error = assert_raises(Runewarp::Error) { release!(output_path) }

      assert_includes(error.message, "linux/amd64 provenance builder \"https://github.com/runewarp/runewarp/actions/runs/9999\" is not the trusted Images run 4242")
      assert_empty(@registry.created)
    end
  end

  def test_source_without_both_release_architectures_is_not_promoted
    amd64_only = ImageFixtures.image_index("linux/amd64" => AMD64_IMAGE)
    @source_digest = @registry.push(SOURCE_TAG_REF, amd64_only, provenance: ImageFixtures.provenance("linux/amd64" => ImageFixtures.slsa_v02))

    with_output do |output_path|
      error = assert_raises(Runewarp::Error) { release!(output_path) }

      assert_includes(error.message, "must contain exactly linux/amd64 and linux/arm64, found linux/amd64")
      assert_empty(@registry.created)
    end
  end

  def test_source_missing_arm64_provenance_is_not_promoted
    repush_source(ImageFixtures.provenance("linux/amd64" => ImageFixtures.slsa_v02))

    with_output do |output_path|
      error = assert_raises(Runewarp::Error) { release!(output_path) }

      assert_includes(error.message, "has no linux/arm64 provenance")
      assert_empty(@registry.created)
    end
  end

  def test_slsa_v1_provenance_is_accepted
    v1 = {
      "buildDefinition" => { "externalParameters" => { "request" => { "args" => { "build-arg:RUNEWARP_BUILD_COMMIT" => COMMIT } } } },
      "runDetails" => { "builder" => { "id" => "https://github.com/runewarp/runewarp/actions/runs/4242/attempts/2" } }
    }
    repush_source(ImageFixtures.provenance("linux/amd64" => v1, "linux/arm64" => v1))

    with_output do |output_path|
      release!(output_path)

      assert_file_has_line(output_path, "signature_verified=true")
    end
  end
  def test_cosign_finds_signatures_at_the_digest_signature_tag
    hex = @source_digest.delete_prefix("sha256:")

    assert_equal("#{REPOSITORY}:sha256-#{hex}.sig", Runewarp::ImageLineage::Cosign.signature_tag_ref(release_digest_ref))
  end

  def test_cosign_verifies_against_the_release_workflow_identity_and_github_issuer
    shell_singleton = Runewarp::Shell.singleton_class
    original_successful = shell_singleton.instance_method(:successful?)
    commands = []
    shell_singleton.define_method(:successful?) do |*command, **_options|
      commands << command
      true
    end

    pattern = Runewarp::ImageLineage.signing_identity_pattern("runewarp/runewarp", "v0.3.0")
    Runewarp::ImageLineage::Cosign.new.verified?(release_digest_ref, identity_pattern: pattern)

    assert_equal(
      ["cosign", "verify", "--certificate-identity-regexp", pattern, "--certificate-oidc-issuer", "https://token.actions.githubusercontent.com", release_digest_ref],
      commands.first
    )
    assert_match(Regexp.new(pattern), TAG_IDENTITY)
    assert_match(Regexp.new(pattern), "https://github.com/runewarp/runewarp/.github/workflows/release.yml@refs/heads/main")
    refute_match(Regexp.new(pattern), "https://github.com/runewarp/runewarp/.github/workflows/release.yml@refs/heads/feature")
    refute_match(Regexp.new(pattern), "https://github.com/runewarp/runewarp/.github/workflows/images.yml@refs/heads/main")
    refute_match(Regexp.new(pattern), "https://github.com/runewarp/runewarp/.github/workflows/release.yml@refs/tags/v0.3.01")
  ensure
    shell_singleton.define_method(:successful?, original_successful)
  end
end
