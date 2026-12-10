# frozen_string_literal: true

require_relative "support/test_helper"
require_relative "support/image_fixtures"
require_relative "../lib/runewarp"

class ImageLineageTest < Minitest::Test
  REPOSITORY = ImageFixtures::IMAGE_REPOSITORY
  COMMIT = ImageFixtures::RELEASE_COMMIT
  SOURCE_TAG_REF = "#{REPOSITORY}:1234567890ab".freeze
  PRIMARY_REF = "#{REPOSITORY}:0.3.0".freeze
  MINOR_REF = "#{REPOSITORY}:0.3".freeze
  MAJOR_REF = "#{REPOSITORY}:0".freeze
  LATEST_REF = "#{REPOSITORY}:latest".freeze
  DOCKER_TAGS = [PRIMARY_REF, MINOR_REF, MAJOR_REF, LATEST_REF].freeze
  TAG_IDENTITY = "https://github.com/runewarp/runewarp/.github/workflows/release.yml@refs/tags/v0.3.0"
  IMAGES_IDENTITY = "https://github.com/runewarp/runewarp/.github/workflows/images.yml@refs/heads/main"
  AMD64_IMAGE = ImageFixtures.digest("amd64-image")
  ARM64_IMAGE = ImageFixtures.digest("arm64-image")

  # An in-memory registry: tags point at raw manifests, and digest refs resolve any raw
  # manifest pushed so far.
  class FakeRegistry
    attr_reader :created, :probes, :planned_calls

    def initialize
      @tags = {}
      @manifests = {}
      @provenance = {}
      @created = []
      @probes = []
      @planned_calls = []
      @on_create = nil
      @on_planned = nil
    end

    def push(tag_ref, raw, provenance: nil)
      digest = ImageFixtures.index_digest(raw)
      @manifests[digest] = raw
      @provenance[digest] = provenance if provenance
      @tags[tag_ref] = raw unless tag_ref.nil?
      digest
    end

    def on_create(&block)
      @on_create = block
    end

    def on_planned(&block)
      @on_planned = block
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
      @planned_calls << [tags, source]
      @on_planned&.call(tags, source)
      "#{created_index(source)}#{@planned_index_suffix || "\n"}"
    end

    def create_index(tags:, source:)
      @created << [tags, source]
      raw = created_index(source)
      tags.each { |tag| @tags[tag] = raw }
      @on_create&.call(tags, source)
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
      @sign_identity_override = nil
      @hidden_verifies = 0
    end

    def hide_new_signatures_for!(verifies)
      @hidden_verifies = verifies
    end

    def interrupt_next_sign!
      @interrupt_next_sign = true
    end

    def sign_with_identity(identity)
      @sign_identity_override = identity
    end

    def add_signature(image_ref, identity)
      @signatures[image_ref] << identity
    end

    def verified?(image_ref, identity_pattern:)
      if @hidden_verifies.positive? && @signed.include?(image_ref)
        @hidden_verifies -= 1
        return false
      end

      @signatures[image_ref].any? { |identity| identity.match?(Regexp.new(identity_pattern)) }
    end

    def sign(image_ref)
      if @interrupt_next_sign
        @interrupt_next_sign = false
        raise Interrupt
      end

      @signed << image_ref
      add_signature(image_ref, @sign_identity_override || @identity)
    end
  end

  def teardown
    ENV["RUNEWARP_POST_SIGN_VERIFY_DELAYS"] = @previous_verify_delays
  end

  def setup
    @previous_verify_delays = ENV["RUNEWARP_POST_SIGN_VERIFY_DELAYS"]
    ENV["RUNEWARP_POST_SIGN_VERIFY_DELAYS"] = "0,0"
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

  def candidate!(output_path)
    Runewarp::ImageLineage.candidate!(
      image_repository: REPOSITORY,
      images_lineages: @lineages || [{ "run_id" => "4242", "digest" => @source_digest }],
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

  def rehearse!
    Runewarp::ImageLineage.rehearse!(
      image_repository: REPOSITORY,
      images_lineages: @lineages || [{ "run_id" => "4242", "digest" => @source_digest }],
      docker_tags: DOCKER_TAGS.join("\n"),
      registry: @registry
    )
  end

  def promote!(output_path: nil, published_versions: -> { ["0.3.0"] }, dry_run: false, release_version: "0.3.0", release_tag: "v0.3.0", source_ref: release_digest_ref)
    Runewarp::ImageLineage.promote!(
      image_repository: REPOSITORY,
      source_ref: source_ref,
      release_version: release_version,
      release_tag: release_tag,
      repository: "runewarp/runewarp",
      registry: @registry,
      signer: @signer,
      published_versions: published_versions,
      dry_run: dry_run,
      github_output: output_path
    )
  end

  def verify_published!(published_versions: -> { ["0.3.0"] }, release_version: "0.3.0", source_ref: release_digest_ref)
    Runewarp::ImageLineage.verify_published!(
      image_repository: REPOSITORY,
      source_ref: source_ref,
      release_version: release_version,
      registry: @registry,
      published_versions: published_versions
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

  # Candidate step

  def test_candidate_verifies_dry_runs_and_signs_without_creating_tags
    with_output do |output_path|
      candidate!(output_path)

      assert_empty(@registry.created, "candidate must not create Docker tags")
      assert_equal([[DOCKER_TAGS, release_digest_ref]], @registry.planned_calls)
      assert_equal([["#{REPOSITORY}@#{AMD64_IMAGE}", "linux/amd64"]], @registry.probes)
      assert_equal([release_digest_ref], @signer.signed)
      assert_file_has_line(output_path, "digest=#{@source_digest}")
      assert_file_has_line(output_path, "image_ref=#{release_digest_ref}")
      assert_file_has_line(output_path, "signature_verified=true")
    end
  end

  def test_candidate_signs_release_identity_when_another_identity_already_signed_the_digest
    @signer.add_signature(release_digest_ref, IMAGES_IDENTITY)

    with_output do |output_path|
      candidate!(output_path)

      assert_equal([release_digest_ref], @signer.signed)
      assert(@signer.verified?(release_digest_ref, identity_pattern: Runewarp::ImageLineage.signing_identity_pattern("runewarp/runewarp", "v0.3.0")))
      assert_file_has_line(output_path, "signature_verified=true")
    end
  end

  def test_candidate_rerun_skips_signing_when_release_identity_already_verifies
    @signer.add_signature(release_digest_ref, TAG_IDENTITY)

    with_output do |output_path|
      candidate!(output_path)

      assert_empty(@signer.signed)
      assert_empty(@registry.created)
      assert_file_has_line(output_path, "digest=#{@source_digest}")
      assert_file_has_line(output_path, "signature_verified=true")
    end
  end

  def test_candidate_fails_when_signature_still_does_not_verify_after_signing
    @signer.sign_with_identity("https://github.com/someone/fork/.github/workflows/release.yml@refs/tags/v0.3.0")

    with_output do |output_path|
      error = assert_raises(Runewarp::Error) { candidate!(output_path) }

      assert_includes(error.message, "did not verify after signing")
      assert_equal([release_digest_ref], @signer.signed)
    end
  end

  def test_candidate_interrupted_signing_is_repaired_by_a_rerun
    @signer.interrupt_next_sign!

    with_output do |output_path|
      assert_raises(Interrupt) { candidate!(output_path) }

      assert_empty(@registry.created)
      assert_empty(@signer.signed)
    end

    with_output do |output_path|
      candidate!(output_path)

      assert_empty(@registry.created)
      assert_equal([release_digest_ref], @signer.signed)
      assert_file_has_line(output_path, "digest=#{@source_digest}")
      assert_file_has_line(output_path, "signature_verified=true")
    end
  end

  def test_candidate_accepts_dev_image_reporting_baked_in_release_commit
    @release_version = "0.3.0-dev"
    @registry.version_line = "runewarp 0.3.0-dev (1234567890ab)\n"

    with_output do |output_path|
      candidate!(output_path)

      assert_empty(@registry.created)
      assert_equal([release_digest_ref], @signer.signed)
    end
  end

  def test_candidate_rejects_wrong_stable_version_output
    assert_version_line_rejected("runewarp 0.3.1\n")
  end

  def test_candidate_rejects_dev_build_for_stable_release
    assert_version_line_rejected("runewarp 0.3.0-dev (1234567890ab)\n")
  end

  def test_candidate_rejects_wrong_commit_in_dev_version_output
    @release_version = "0.3.0-dev"
    assert_version_line_rejected("runewarp 0.3.0-dev (ffffffffffff)\n")
  end

  def assert_version_line_rejected(version_line)
    @registry.version_line = version_line

    with_output do |output_path|
      error = assert_raises(Runewarp::Error) { candidate!(output_path) }

      assert_includes(error.message, "expected exactly")
      assert_empty(@registry.created)
      assert_empty(@signer.signed)
    end
  end

  def test_candidate_stops_when_planned_index_changes_digest
    @registry.reserialize_on_create!

    with_output do |output_path|
      error = assert_raises(Runewarp::Error) { candidate!(output_path) }

      assert_includes(error.message, "promotion would publish another index than #{release_digest_ref}")
      assert_empty(@registry.created)
      assert_empty(@signer.signed)
    end
  end

  def test_candidate_tolerates_crlf_line_ending_from_dry_run
    @registry.planned_index_suffix = "\r\n"

    with_output do |output_path|
      candidate!(output_path)

      assert_empty(@registry.created)
      assert_file_has_line(output_path, "digest=#{@source_digest}")
      assert_file_has_line(output_path, "signature_verified=true")
    end
  end

  def test_candidate_rejects_extra_trailing_newline_from_dry_run
    @registry.planned_index_suffix = "\n\n"

    with_output do |output_path|
      error = assert_raises(Runewarp::Error) { candidate!(output_path) }

      assert_includes(error.message, "promotion would publish another index than #{release_digest_ref}")
      assert_empty(@signer.signed)
    end
  end

  def test_candidate_rejects_source_built_from_another_commit
    repush_source(authentic_provenance(commit: "f" * 40))

    with_output do |output_path|
      error = assert_raises(Runewarp::Error) { candidate!(output_path) }

      assert_includes(error.message, "linux/amd64 provenance was built from commit \"#{'f' * 40}\", expected #{COMMIT}")
      assert_empty(@signer.signed)
    end
  end

  def test_candidate_rejects_source_built_outside_trusted_images_run
    repush_source(authentic_provenance(run_id: 9999))

    with_output do |output_path|
      error = assert_raises(Runewarp::Error) { candidate!(output_path) }

      assert_includes(error.message, "linux/amd64 provenance builder \"https://github.com/runewarp/runewarp/actions/runs/9999\" is not the trusted Images run 4242")
      assert_empty(@signer.signed)
    end
  end

  def test_candidate_rejects_source_without_both_release_architectures
    amd64_only = ImageFixtures.image_index("linux/amd64" => AMD64_IMAGE)
    @source_digest = @registry.push(SOURCE_TAG_REF, amd64_only, provenance: ImageFixtures.provenance("linux/amd64" => ImageFixtures.slsa_v02))

    with_output do |output_path|
      error = assert_raises(Runewarp::Error) { candidate!(output_path) }

      assert_includes(error.message, "must contain exactly linux/amd64 and linux/arm64, found linux/amd64")
      assert_empty(@signer.signed)
    end
  end

  def test_candidate_rejects_source_missing_arm64_provenance
    repush_source(ImageFixtures.provenance("linux/amd64" => ImageFixtures.slsa_v02))

    with_output do |output_path|
      error = assert_raises(Runewarp::Error) { candidate!(output_path) }

      assert_includes(error.message, "has no linux/arm64 provenance")
      assert_empty(@signer.signed)
    end
  end

  def test_candidate_accepts_slsa_v1_provenance
    v1 = {
      "buildDefinition" => { "externalParameters" => { "request" => { "args" => { "build-arg:RUNEWARP_BUILD_COMMIT" => COMMIT } } } },
      "runDetails" => { "builder" => { "id" => "https://github.com/runewarp/runewarp/actions/runs/4242/attempts/2" } }
    }
    repush_source(ImageFixtures.provenance("linux/amd64" => v1, "linux/arm64" => v1))

    with_output do |output_path|
      candidate!(output_path)

      assert_file_has_line(output_path, "signature_verified=true")
    end
  end

  # Rehearse step

  def test_rehearse_runs_planned_index_comparison_without_creating_tags_or_signing
    rehearse!

    assert_equal([[DOCKER_TAGS, release_digest_ref]], @registry.planned_calls)
    assert_empty(@registry.created)
    assert_empty(@signer.signed)
  end

  def test_rehearse_fails_when_planned_index_changes_digest
    @registry.reserialize_on_create!

    error = assert_raises(Runewarp::Error) { rehearse! }

    assert_includes(error.message, "promotion would publish another index than #{release_digest_ref}")
    assert_empty(@registry.created)
  end

  # Promote step

  def test_promote_writes_version_tag_and_all_owned_aliases_and_verifies_signature
    @signer.add_signature(release_digest_ref, TAG_IDENTITY)

    with_output do |output_path|
      promote!(output_path: output_path)

      DOCKER_TAGS.each do |tag|
        assert_equal(@source_digest, Runewarp::ImageLineage.index_digest(@registry.raw_manifest(tag)))
      end
      assert_file_has_line(output_path, "digest=#{@source_digest}")
      assert_file_has_line(output_path, "signature_verified=true")
    end
  end

  def test_promote_for_older_release_does_not_move_floating_aliases_backwards
    newer_index = ImageFixtures.image_index("linux/amd64" => ImageFixtures.digest("newer-amd64"), "linux/arm64" => ImageFixtures.digest("newer-arm64"))
    newer_digest = @registry.push("#{REPOSITORY}:0.4.0", newer_index)
    @registry.push(MAJOR_REF, newer_index)
    @registry.push(LATEST_REF, newer_index)
    @signer.add_signature(release_digest_ref, TAG_IDENTITY)

    promote!(published_versions: -> { %w[0.3.0 0.4.0] })

    assert_equal(@source_digest, Runewarp::ImageLineage.index_digest(@registry.raw_manifest(PRIMARY_REF)))
    assert_equal(@source_digest, Runewarp::ImageLineage.index_digest(@registry.raw_manifest(MINOR_REF)))
    assert_equal(newer_digest, Runewarp::ImageLineage.index_digest(@registry.raw_manifest(MAJOR_REF)), "0 must stay at 0.4.0")
    assert_equal(newer_digest, Runewarp::ImageLineage.index_digest(@registry.raw_manifest(LATEST_REF)), "latest must stay at 0.4.0")
    assert_equal([[[PRIMARY_REF], release_digest_ref], [[MINOR_REF], release_digest_ref]], @registry.created)
  end

  def test_promote_for_older_patch_moves_no_floating_aliases
    newer_index = ImageFixtures.image_index("linux/amd64" => ImageFixtures.digest("patch-amd64"), "linux/arm64" => ImageFixtures.digest("patch-arm64"))
    newer_digest = @registry.push("#{REPOSITORY}:0.3.1", newer_index)
    @registry.push(MINOR_REF, newer_index)
    @registry.push(MAJOR_REF, newer_index)
    @registry.push(LATEST_REF, newer_index)
    @signer.add_signature(release_digest_ref, TAG_IDENTITY)

    promote!(published_versions: -> { %w[0.3.0 0.3.1] })

    assert_equal(@source_digest, Runewarp::ImageLineage.index_digest(@registry.raw_manifest(PRIMARY_REF)))
    assert_equal(newer_digest, Runewarp::ImageLineage.index_digest(@registry.raw_manifest(MINOR_REF)))
    assert_equal(newer_digest, Runewarp::ImageLineage.index_digest(@registry.raw_manifest(MAJOR_REF)))
    assert_equal(newer_digest, Runewarp::ImageLineage.index_digest(@registry.raw_manifest(LATEST_REF)))
    assert_equal([[[PRIMARY_REF], release_digest_ref]], @registry.created)
  end

  def test_promote_rechecks_alias_ownership_right_before_each_write
    @signer.add_signature(release_digest_ref, TAG_IDENTITY)
    versions = %w[0.3.0]
    @registry.on_planned do |tags, _source|
      versions = %w[0.3.0 0.4.0] if tags == [MAJOR_REF]
    end

    promote!(published_versions: -> { versions })

    assert_equal(@source_digest, Runewarp::ImageLineage.index_digest(@registry.raw_manifest(PRIMARY_REF)))
    assert_equal(@source_digest, Runewarp::ImageLineage.index_digest(@registry.raw_manifest(MINOR_REF)))
    refute(@registry.tag_exists?(MAJOR_REF), "0 became owned by 0.4.0 during its dry run before write")
    refute(@registry.tag_exists?(LATEST_REF), "latest became owned by 0.4.0 before write")
  end

  def test_promote_recovers_floating_aliases_after_interruption_past_version_tag
    @registry.push(PRIMARY_REF, @source_index)
    @signer.add_signature(release_digest_ref, TAG_IDENTITY)

    promote!

    DOCKER_TAGS.each do |tag|
      assert_equal(@source_digest, Runewarp::ImageLineage.index_digest(@registry.raw_manifest(tag)))
    end
    assert_equal(
      [[[MINOR_REF], release_digest_ref], [[MAJOR_REF], release_digest_ref], [[LATEST_REF], release_digest_ref]],
      @registry.created
    )
  end

  def test_promote_rerun_makes_no_writes_when_all_owned_tags_already_match
    DOCKER_TAGS.each { |tag| @registry.push(tag, @source_index) }
    @signer.add_signature(release_digest_ref, TAG_IDENTITY)

    promote!

    assert_empty(@registry.created)
  end

  def test_promote_fails_when_existing_version_tag_points_at_another_digest
    other_index = ImageFixtures.image_index("linux/amd64" => AMD64_IMAGE, "linux/arm64" => ImageFixtures.digest("other-arm64"))
    @registry.push(PRIMARY_REF, other_index)
    @signer.add_signature(release_digest_ref, TAG_IDENTITY)

    error = assert_raises(Runewarp::Error) { promote! }

    assert_includes(error.message, "#{PRIMARY_REF} already points at")
    assert_empty(@registry.created)
    refute(@registry.tag_exists?(LATEST_REF))
  end

  # The fake signer has no tag lookup, so release verification must rely on cosign verify alone.
  def test_promote_fails_when_no_signature_verifies_for_the_release_identity
    error = assert_raises(Runewarp::Error) { promote! }
    assert_includes(error.message, "#{release_digest_ref} has no signature that verifies for the release workflow identity")
    assert_empty(@registry.created)

    @signer.add_signature(release_digest_ref, IMAGES_IDENTITY)
    error = assert_raises(Runewarp::Error) { promote! }
    assert_includes(error.message, "#{release_digest_ref} has no signature that verifies for the release workflow identity")
    assert_empty(@registry.created)
  end

  def test_promote_dry_run_validates_without_writing_tags
    @signer.add_signature(release_digest_ref, TAG_IDENTITY)

    promote!(dry_run: true)

    assert_empty(@registry.created)
    refute_empty(@registry.planned_calls)
  end

  # Verify published tags

  def test_verify_published_checks_version_tag_and_owned_aliases_against_recorded_digest
    newer_index = ImageFixtures.image_index("linux/amd64" => ImageFixtures.digest("newer-amd64"), "linux/arm64" => ImageFixtures.digest("newer-arm64"))
    @registry.push(PRIMARY_REF, @source_index)
    @registry.push(MINOR_REF, @source_index)
    @registry.push(MAJOR_REF, newer_index)
    @registry.push(LATEST_REF, newer_index)

    verify_published!(published_versions: -> { %w[0.3.0 0.4.0] })

    @registry.push(MINOR_REF, newer_index)
    error = assert_raises(Runewarp::Error) { verify_published!(published_versions: -> { %w[0.3.0 0.4.0] }) }
    assert_includes(error.message, "#{MINOR_REF} points at")
  end

  # Cosign and signing identity

  def test_cosign_verifies_only_against_the_release_workflow_tag_identity_and_github_issuer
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
    refute_match(Regexp.new(pattern), "https://github.com/runewarp/runewarp/.github/workflows/release.yml@refs/heads/main")
    refute_match(Regexp.new(pattern), "https://github.com/runewarp/runewarp/.github/workflows/release.yml@refs/heads/feature")
    refute_match(Regexp.new(pattern), "https://github.com/runewarp/runewarp/.github/workflows/images.yml@refs/heads/main")
    refute_match(Regexp.new(pattern), "https://github.com/runewarp/runewarp/.github/workflows/release.yml@refs/tags/v0.3.01")
  ensure
    shell_singleton.define_method(:successful?, original_successful)
  end

  # Main image signing (Images workflow)

  def test_sign_main_signs_and_verifies_merged_digest_for_images_identity
    signer = FakeSigner.new(identity: IMAGES_IDENTITY)

    Runewarp::ImageLineage.sign_main!(
      image_repository: REPOSITORY,
      digest: @source_digest,
      repository: "runewarp/runewarp",
      signer: signer
    )

    assert_equal([release_digest_ref], signer.signed)
    assert(signer.verified?(release_digest_ref, identity_pattern: Runewarp::ImageLineage.images_signing_identity_pattern("runewarp/runewarp")))
  end

  def test_sign_main_rerun_skips_signing_when_images_identity_already_verifies
    signer = FakeSigner.new(identity: IMAGES_IDENTITY)
    signer.add_signature(release_digest_ref, IMAGES_IDENTITY)

    Runewarp::ImageLineage.sign_main!(
      image_repository: REPOSITORY,
      digest: @source_digest,
      repository: "runewarp/runewarp",
      signer: signer
    )

    assert_empty(signer.signed)
  end

  def test_sign_main_reverifies_until_a_fresh_signature_is_visible
    signer = FakeSigner.new(identity: "https://github.com/runewarp/runewarp/.github/workflows/images.yml@refs/heads/main")
    signer.hide_new_signatures_for!(2)

    Runewarp::ImageLineage.sign_main!(
      image_repository: REPOSITORY,
      digest: @source_digest,
      repository: "runewarp/runewarp",
      signer: signer
    )

    assert_equal([release_digest_ref], signer.signed)
  end

  def test_sign_main_fails_when_signature_does_not_verify_after_signing
    signer = FakeSigner.new(identity: "https://github.com/someone/fork/.github/workflows/images.yml@refs/heads/main")

    error = assert_raises(Runewarp::Error) do
      Runewarp::ImageLineage.sign_main!(
        image_repository: REPOSITORY,
        digest: @source_digest,
        repository: "runewarp/runewarp",
        signer: signer
      )
    end

    assert_includes(error.message, "did not verify after signing")
    assert_equal([release_digest_ref], signer.signed)
  end

  def test_sign_main_rejects_unpinned_digest
    signer = FakeSigner.new(identity: IMAGES_IDENTITY)

    error = assert_raises(Runewarp::Error) do
      Runewarp::ImageLineage.sign_main!(
        image_repository: REPOSITORY,
        digest: "main",
        repository: "runewarp/runewarp",
        signer: signer
      )
    end

    assert_includes(error.message, "must be pinned by sha256 digest")
    assert_empty(signer.signed)
  end

  def test_candidate_adds_release_signature_after_sign_main_signed_the_digest
    @signer.sign_with_identity(IMAGES_IDENTITY)
    Runewarp::ImageLineage.sign_main!(
      image_repository: REPOSITORY,
      digest: @source_digest,
      repository: "runewarp/runewarp",
      signer: @signer
    )

    @signer.sign_with_identity(TAG_IDENTITY)
    with_output do |output_path|
      candidate!(output_path)

      assert_equal([release_digest_ref, release_digest_ref], @signer.signed)
      assert(@signer.verified?(release_digest_ref, identity_pattern: Runewarp::ImageLineage.images_signing_identity_pattern("runewarp/runewarp")))
      assert(@signer.verified?(release_digest_ref, identity_pattern: Runewarp::ImageLineage.signing_identity_pattern("runewarp/runewarp", "v0.3.0")))
      assert_file_has_line(output_path, "signature_verified=true")
    end
  end

  def test_cosign_verifies_only_against_the_images_workflow_main_identity_and_github_issuer
    shell_singleton = Runewarp::Shell.singleton_class
    original_successful = shell_singleton.instance_method(:successful?)
    commands = []
    shell_singleton.define_method(:successful?) do |*command, **_options|
      commands << command
      true
    end

    pattern = Runewarp::ImageLineage.images_signing_identity_pattern("runewarp/runewarp")
    Runewarp::ImageLineage::Cosign.new.verified?(release_digest_ref, identity_pattern: pattern)

    assert_equal(
      ["cosign", "verify", "--certificate-identity-regexp", pattern, "--certificate-oidc-issuer", "https://token.actions.githubusercontent.com", release_digest_ref],
      commands.first
    )
    assert_match(Regexp.new(pattern), IMAGES_IDENTITY)
    refute_match(Regexp.new(pattern), "https://github.com/runewarp/runewarp/.github/workflows/images.yml@refs/heads/feature")
    refute_match(Regexp.new(pattern), "https://github.com/runewarp/runewarp/.github/workflows/images.yml@refs/tags/v0.3.0")
    refute_match(Regexp.new(pattern), "https://github.com/runewarp/runewarp/.github/workflows/release.yml@refs/heads/main")
    refute_match(Regexp.new(pattern), "https://github.com/someone/fork/.github/workflows/images.yml@refs/heads/main")
  ensure
    shell_singleton.define_method(:successful?, original_successful)
  end

  def test_release_docker_image_sign_main_cli_signs_verifies_and_fails_when_unverified
    Dir.mktmpdir do |temp_dir|
      bin_dir = File.join(temp_dir, "bin")
      FileUtils.mkdir_p(bin_dir)
      log_path = File.join(temp_dir, "cosign.log")
      state_path = File.join(temp_dir, "signed")
      cosign_path = File.join(bin_dir, "cosign")
      File.write(cosign_path, <<~SH)
        #!/bin/sh
        printf '%s\\n' "$*" >> "#{log_path}"
        case "$1" in
          verify)
            if [ "${FAKE_COSIGN_ALWAYS_FAIL_VERIFY:-}" = "1" ]; then
              exit 1
            fi
            [ -f "#{state_path}" ]
            ;;
          sign)
            touch "#{state_path}"
            exit 0
            ;;
          *)
            exit 2
            ;;
        esac
      SH
      FileUtils.chmod(0o755, cosign_path)

      env = {
        "PATH" => "#{bin_dir}:#{ENV.fetch('PATH')}",
        "REPOSITORY" => "runewarp/runewarp",
        "IMAGE_REPOSITORY" => REPOSITORY,
        "IMAGE_DIGEST" => @source_digest
      }

      result = run_command(ruby_script("scripts", "release-docker-image"), "sign-main", env: env)
      assert(result.success?, "expected sign-main CLI to succeed, stderr: #{result.stderr}")

      expected_verify = "verify --certificate-identity-regexp ^https://github\\.com/runewarp/runewarp/\\.github/workflows/images\\.yml@refs/heads/main$ --certificate-oidc-issuer https://token.actions.githubusercontent.com #{release_digest_ref}"
      expected_sign = "sign --yes #{release_digest_ref}"
      assert_equal([expected_verify, expected_sign, expected_verify], File.readlines(log_path, chomp: true))

      FileUtils.rm_f(state_path)
      File.write(log_path, "")
      failed = run_command(
        ruby_script("scripts", "release-docker-image"),
        "sign-main",
        env: env.merge("FAKE_COSIGN_ALWAYS_FAIL_VERIFY" => "1")
      )
      refute(failed.success?)
      assert_includes(failed.stderr, "did not verify after signing")
      assert_equal([expected_verify, expected_sign, expected_verify, expected_verify, expected_verify], File.readlines(log_path, chomp: true))
    end
  end
end
