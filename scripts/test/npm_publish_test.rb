# frozen_string_literal: true

require_relative "support/test_helper"
require_relative "../lib/runewarp"
require_relative "../lib/runewarp/npm_publish"
require "base64"
require "digest"
require "json"
require "stringio"

class NpmPublishTest < Minitest::Test
  REPOSITORY = "runewarp/runewarp"
  REGISTRY = "https://registry.npmjs.org"
  VERSION = "0.4.0"
  EXPECTED_OWNER = "dtcristo"
  TARBALL_BYTES = "verified-runewarp-npm-tarball-bytes"
  SHA256 = Digest::SHA256.hexdigest(TARBALL_BYTES)
  SHA512_HEX = Digest::SHA512.hexdigest(TARBALL_BYTES)
  INTEGRITY = "sha512-#{Digest::SHA512.base64digest(TARBALL_BYTES)}".freeze
  OTHER_INTEGRITY = "sha512-#{Digest::SHA512.base64digest('conflicting-tarball-bytes')}".freeze
  WORKFLOW_COMMIT = "1" * 40
  RELEASE_COMMIT = "2" * 40

  def provenance_bundle(version: VERSION, sha512_hex: SHA512_HEX, repo: REPOSITORY,
                        workflow_path: ".github/workflows/publish.yml",
                        workflow_ref: "refs/tags/v#{version}",
                        builder_id: "https://github.com/actions/runner/github-hosted")
    statement = {
      "_type" => "https://in-toto.io/Statement/v1",
      "subject" => [
        {
          "name" => "pkg:npm/runewarp@#{version}",
          "digest" => { "sha512" => sha512_hex }
        }
      ],
      "predicateType" => "https://slsa.dev/provenance/v1",
      "predicate" => {
        "buildDefinition" => {
          "buildType" => "https://slsa-framework.github.io/github-actions-buildtypes/workflow/v1",
          "externalParameters" => {
            "workflow" => {
              "ref" => workflow_ref,
              "repository" => "https://github.com/#{repo}",
              "path" => workflow_path
            }
          }
        },
        "runDetails" => {
          "builder" => { "id" => builder_id }
        }
      }
    }
    {
      "attestations" => [
        {
          "predicateType" => "https://slsa.dev/provenance/v1",
          "bundle" => {
            "mediaType" => "application/vnd.dev.sigstore.bundle+json;version=0.1",
            "verificationMaterial" => { "certificate" => { "rawBytes" => "ZmFrZQ==" } },
            "dsseEnvelope" => {
              "payloadType" => "application/vnd.in-toto+json",
              "payload" => Base64.strict_encode64(JSON.generate(statement)),
              "signatures" => [{ "sig" => "ZmFrZS1zaWc=" }]
            }
          }
        }
      ]
    }
  end

  def packument(versions:, latest: nil, name: "runewarp", maintainers: [{ "name" => EXPECTED_OWNER, "email" => "owner@example.com" }])
    dist_tags = {}
    dist_tags["latest"] = latest unless latest.nil?
    doc = {
      "name" => name,
      "dist-tags" => dist_tags,
      "versions" => versions
    }
    doc["maintainers"] = maintainers unless maintainers.nil?
    doc
  end

  def version_entry(version:, integrity:, name: "runewarp", attestations_url: nil)
    dist = { "integrity" => integrity }
    if attestations_url
      dist["attestations"] = {
        "url" => attestations_url,
        "provenance" => { "predicateType" => "https://slsa.dev/provenance/v1" }
      }
    end
    { "name" => name, "version" => version, "dist" => dist }
  end

  def write_tarball(dir, filename: "runewarp-#{VERSION}.tgz", bytes: TARBALL_BYTES)
    path = File.join(dir, filename)
    File.binwrite(path, bytes)
    path
  end

  def passing_attestation_verifier
    calls = []
    verifier = lambda do |assets, repository:, tag:, release_commit:|
      calls << { assets: assets, repository: repository, tag: tag, release_commit: release_commit }
    end
    [verifier, calls]
  end

  def sequence_fetcher(packument_responses, static_responses = {})
    calls = []
    index = 0
    fetcher = lambda do |uri|
      url = uri.to_s
      calls << url
      if static_responses.key?(url)
        static_responses[url]
      else
        response = packument_responses[index] || packument_responses.last
        index += 1
        response
      end
    end
    [fetcher, calls]
  end

  def with_pinned_toolchain_shims(dir, node_version: "v26.13.0", npm_version: "11.20.0")
    shim_bin = File.join(dir, "toolchain-bin")
    FileUtils.mkdir_p(shim_bin)
    node_path = File.join(shim_bin, "node")
    npm_path = File.join(shim_bin, "npm")
    File.write(node_path, <<~SH)
      #!/bin/sh
      if [ "$1" = "--version" ]; then
        printf '%s\\n' '#{node_version}'
        exit 0
      fi
      printf 'unexpected node args: %s\\n' "$*" >&2
      exit 1
    SH
    File.write(npm_path, <<~SH)
      #!/bin/sh
      if [ "$1" = "--version" ]; then
        printf '%s\\n' '#{npm_version}'
        exit 0
      fi
      printf 'unexpected npm args: %s\\n' "$*" >&2
      exit 1
    SH
    File.chmod(0o755, node_path, npm_path)
    old_path = ENV["PATH"]
    ENV["PATH"] = "#{shim_bin}:#{old_path}"
    yield shim_bin
  ensure
    ENV["PATH"] = old_path if old_path
  end

  def test_prepare_rebuilds_writes_github_outputs_and_step_summary
    Dir.mktmpdir("npm-prepare-test") do |dir|
      output_path = File.join(dir, "github-output")
      summary_path = File.join(dir, "step-summary.md")
      out_dir = File.join(dir, "candidate")
      rebuilder = lambda do |version:, out:, repo_root:, repository:, expected_commit:, emit_json:|
        assert_equal(VERSION, version)
        assert_equal(out_dir, out)
        assert_equal("/tmp/release-source", repo_root)
        assert_equal(REPOSITORY, repository)
        assert_equal(RELEASE_COMMIT, expected_commit)
        assert_equal(false, emit_json)
        FileUtils.mkdir_p(out)
        path = write_tarball(out)
        {
          filename: "runewarp-#{version}.tgz",
          packed: TARBALL_BYTES.bytesize,
          unpacked: 1024,
          sha256: SHA256,
          integrity: INTEGRITY,
          version: version,
          tag: "v#{version}",
          commit: RELEASE_COMMIT,
          path: path
        }
      end

      out_io = StringIO.new
      err_io = StringIO.new
      result = Runewarp::NpmPublish.prepare!(
        version: VERSION,
        repo_root: "/tmp/release-source",
        out: out_dir,
        repository: REPOSITORY,
        workflow_commit: WORKFLOW_COMMIT,
        expected_commit: RELEASE_COMMIT,
        github_output: output_path,
        step_summary_path: summary_path,
        rebuilder: rebuilder,
        stdout: out_io,
        stderr: err_io
      )

      assert_equal("runewarp-0.4.0.tgz", result[:filename])
      assert_equal(SHA256, result[:sha256])
      assert_equal(INTEGRITY, result[:integrity])
      assert_equal(WORKFLOW_COMMIT, result[:workflow_commit])

      gh_outputs = File.readlines(output_path, chomp: true).to_h { |line| line.split("=", 2) }
      assert_equal("runewarp-0.4.0.tgz", gh_outputs["filename"])
      assert_equal(SHA256, gh_outputs["sha256"])
      assert_equal(INTEGRITY, gh_outputs["integrity"])
      assert_equal(WORKFLOW_COMMIT, gh_outputs["workflow_commit"])

      summary = File.read(summary_path, encoding: "utf-8")
      assert_includes(summary, WORKFLOW_COMMIT)
      assert_includes(summary, RELEASE_COMMIT)
      assert_includes(summary, INTEGRITY)
      assert_equal(SHA256, JSON.parse(out_io.string).fetch("sha256"))
    end
  end

  def test_publish_refuses_unverified_bytes_before_contacting_registry_or_npm
    Dir.mktmpdir("npm-publish-unverified") do |dir|
      real_tarball = write_tarball(dir)
      symlink_tarball = File.join(dir, "runewarp-0.4.0-link.tgz")
      File.symlink(real_tarball, symlink_tarball)
      symlink_expected_dir = File.join(dir, "sym")
      Dir.mkdir(symlink_expected_dir)
      symlink_expected = File.join(symlink_expected_dir, "runewarp-#{VERSION}.tgz")
      File.symlink(real_tarball, symlink_expected)
      wrong_name = write_tarball(dir, filename: "other-0.4.0.tgz")
      tampered = write_tarball(dir, filename: "tampered.tgz", bytes: "tampered")
      tampered_dir = File.join(dir, "tampered")
      Dir.mkdir(tampered_dir)
      tampered_expected = write_tarball(tampered_dir, bytes: "tampered")

      cases = [
        ["missing tarball", { tarball_path: File.join(dir, "runewarp-#{VERSION}.tgz.missing") }],
        ["symlink tarball", { tarball_path: symlink_expected }],
        ["filename mismatch", { tarball_path: wrong_name }],
        ["sha256 mismatch", { tarball_path: tampered_expected, expected_sha256: SHA256 }],
        ["integrity mismatch", { tarball_path: real_tarball, expected_integrity: OTHER_INTEGRITY }],
        ["failed release attestation", {
          tarball_path: real_tarball,
          attestation_verifier: ->(*, **) { Runewarp::Core.die("release attestation rejected") }
        }],
        ["pre-0.4 version", { version: "0.3.0", tarball_path: tampered }]
      ]

      cases.each do |label, overrides|
        registry_calls = []
        publish_calls = []
        verifier, _v_calls = passing_attestation_verifier
        error = assert_raises(Runewarp::Error, "expected #{label} to fail") do
          Runewarp::NpmPublish.publish!(
            version: overrides.fetch(:version, VERSION),
            tarball_path: overrides.fetch(:tarball_path, real_tarball),
            expected_sha256: overrides.fetch(:expected_sha256, SHA256),
            expected_integrity: overrides.fetch(:expected_integrity, INTEGRITY),
            release_commit: RELEASE_COMMIT,
            workflow_commit: WORKFLOW_COMMIT,
            repository: REPOSITORY,
            registry_url: REGISTRY,
            attestation_verifier: overrides.fetch(:attestation_verifier, verifier),
            http_fetcher: ->(uri) { registry_calls << uri.to_s; { status: 404, body: "{}" } },
            publisher: ->(**kwargs) { publish_calls << kwargs },
            lost_reply_delay_seconds: 0
          )
        end
        refute_empty(error.message, label)
        assert_empty(registry_calls, "#{label} must fail before contacting npm registry")
        assert_empty(publish_calls, "#{label} must fail before invoking npm publish")
      end
    end
  end

  def test_publish_verified_tarball_once_with_clean_oidc_env_and_strips_tokens
    Dir.mktmpdir("npm-publish-clean") do |dir|
      tarball = write_tarball(dir)
      summary_path = File.join(dir, "step-summary.md")
      verifier, verifier_calls = passing_attestation_verifier
      fetcher, registry_calls = sequence_fetcher([
                                                   {
                                                     status: 200,
                                                     body: JSON.generate(packument(
                                                                           latest: "0.3.0",
                                                                           versions: { "0.3.0" => version_entry(version: "0.3.0", integrity: OTHER_INTEGRITY) }
                                                                         ))
                                                   }
                                                 ])
      publish_calls = []
      publisher = lambda do |command:, env:, chdir:|
        publish_calls << { command: command, env: env, chdir: chdir }
        "+ runewarp@0.4.0\n"
      end

      saved_env = {}
      injected = {
        "NPM_TOKEN" => "leaked-npm-token",
        "NODE_AUTH_TOKEN" => "leaked-node-auth-token",
        "npm_config__authToken" => "leaked-config-token",
        "GITHUB_TOKEN" => "leaked-github-token",
        "GITHUB_ENV" => "/tmp/leaked-github-env",
        "GITHUB_PATH" => "/tmp/leaked-github-path",
        "GITHUB_OUTPUT" => "/tmp/leaked-github-output",
        "GITHUB_STEP_SUMMARY" => "/tmp/leaked-github-summary",
        "ACTIONS_ID_TOKEN_REQUEST_URL" => "https://oidc.example/token",
        "ACTIONS_ID_TOKEN_REQUEST_TOKEN" => "oidc-bearer-fixture",
        "GITHUB_ACTIONS" => "true",
        "GITHUB_REPOSITORY" => REPOSITORY,
        "RUNNER_ENVIRONMENT" => "github-hosted"
      }
      injected.each do |key, value|
        saved_env[key] = ENV[key]
        ENV[key] = value
      end

      out_io = StringIO.new
      err_io = StringIO.new
      result = with_pinned_toolchain_shims(dir) do
        Runewarp::NpmPublish.publish!(
          version: VERSION,
          tarball_path: tarball,
          expected_sha256: SHA256,
          expected_integrity: INTEGRITY,
          release_commit: RELEASE_COMMIT,
          workflow_commit: WORKFLOW_COMMIT,
          repository: REPOSITORY,
          registry_url: REGISTRY,
          step_summary_path: summary_path,
          attestation_verifier: verifier,
          http_fetcher: fetcher,
          publisher: publisher,
          lost_reply_delay_seconds: 0,
          stdout: out_io,
          stderr: err_io
        )
      end

      assert_equal(:published, result[:outcome])
      assert_equal(1, verifier_calls.length)
      assert_equal("v#{VERSION}", verifier_calls.first[:tag])
      assert_equal(RELEASE_COMMIT, verifier_calls.first[:release_commit])
      assert_equal(["#{REGISTRY}/runewarp"], registry_calls)
      assert_equal(1, publish_calls.length)

      call = publish_calls.first
      assert_equal(["npm", "publish", "--provenance", "--access", "public", "--ignore-scripts", File.expand_path(tarball)], call[:command])
      assert_nil(call[:env]["NPM_TOKEN"], "NPM_TOKEN must be stripped from npm publish env")
      assert_nil(call[:env]["NODE_AUTH_TOKEN"], "NODE_AUTH_TOKEN must be stripped from npm publish env")
      assert_nil(call[:env]["npm_config__authToken"], "npm_config__authToken must be stripped")
      %w[GITHUB_TOKEN GITHUB_ENV GITHUB_PATH GITHUB_OUTPUT GITHUB_STEP_SUMMARY].each do |excluded|
        assert_nil(call[:env][excluded], "#{excluded} must be stripped from npm publish env")
      end
      assert_equal("https://oidc.example/token", call[:env]["ACTIONS_ID_TOKEN_REQUEST_URL"])
      assert_equal("oidc-bearer-fixture", call[:env]["ACTIONS_ID_TOKEN_REQUEST_TOKEN"])
      assert_equal("true", call[:env]["GITHUB_ACTIONS"])
      assert_equal(REPOSITORY, call[:env]["GITHUB_REPOSITORY"])
      assert_equal("github-hosted", call[:env]["RUNNER_ENVIRONMENT"])
      assert_equal("true", call[:env]["npm_config_ignore_scripts"])
      assert_equal(REGISTRY, call[:env]["npm_config_registry"])
      refute_equal(REPO_ROOT, call[:chdir], "npm publish must run in an isolated scratch dir")

      summary = File.read(summary_path, encoding: "utf-8")
      assert_includes(summary, "published")
      assert_includes(summary, WORKFLOW_COMMIT)
      assert_includes(summary, RELEASE_COMMIT)
      assert_includes(summary, INTEGRITY)
      assert_equal("published", JSON.parse(out_io.string).fetch("outcome"))
    ensure
      saved_env&.each { |key, value| value.nil? ? ENV.delete(key) : ENV[key] = value }
    end
  end

  def test_publish_is_idempotent_noop_when_matching_version_with_provenance_exists
    Dir.mktmpdir("npm-publish-idempotent") do |dir|
      tarball = write_tarball(dir)
      summary_path = File.join(dir, "step-summary.md")
      att_url = "#{REGISTRY}/-/npm/v1/attestations/runewarp@#{VERSION}"
      verifier, _v_calls = passing_attestation_verifier
      fetcher, _r_calls = sequence_fetcher(
        [{
          status: 200,
          body: JSON.generate(packument(
                                latest: VERSION,
                                versions: { VERSION => version_entry(version: VERSION, integrity: INTEGRITY, attestations_url: att_url) }
                              ))
        }],
        att_url => { status: 200, body: JSON.generate(provenance_bundle) }
      )
      publish_calls = []

      result = Runewarp::NpmPublish.publish!(
        version: VERSION,
        tarball_path: tarball,
        expected_sha256: SHA256,
        expected_integrity: INTEGRITY,
        release_commit: RELEASE_COMMIT,
        workflow_commit: WORKFLOW_COMMIT,
        repository: REPOSITORY,
        registry_url: REGISTRY,
        step_summary_path: summary_path,
        attestation_verifier: verifier,
        http_fetcher: fetcher,
        publisher: ->(**kwargs) { publish_calls << kwargs },
        lost_reply_delay_seconds: 0,
        stdout: StringIO.new,
        stderr: StringIO.new
      )

      assert_empty(publish_calls, "matching published version must never invoke npm publish")
      assert_equal(:already_published, result[:outcome])
      assert_equal("refs/tags/v#{VERSION}", result[:provenance_ref])
      summary = File.read(summary_path, encoding: "utf-8")
      assert_includes(summary, "already_published")
      assert_includes(summary, WORKFLOW_COMMIT)
      assert_includes(summary, RELEASE_COMMIT)
      assert_includes(summary, INTEGRITY)
      assert_includes(summary, "refs/tags/v#{VERSION}")
    end
  end

  def test_publish_refuses_conflicting_integrity_and_stale_latest_before_calling_npm
    Dir.mktmpdir("npm-publish-refuse") do |dir|
      tarball = write_tarball(dir)
      verifier, _v_calls = passing_attestation_verifier

      [
        ["conflicting integrity", packument(latest: VERSION, versions: { VERSION => version_entry(version: VERSION, integrity: OTHER_INTEGRITY) }), /conflicting npm package/i],
        ["stale latest newer version", packument(latest: "0.4.1", versions: { "0.4.1" => version_entry(version: "0.4.1", integrity: OTHER_INTEGRITY) }), /backwards/i],
        ["missing provenance on matching version", packument(latest: VERSION, versions: { VERSION => version_entry(version: VERSION, integrity: INTEGRITY) }), /provenance/i]
      ].each do |label, doc, pattern|
        summary_path = File.join(dir, "#{label.tr(' ', '_')}.md")
        publish_calls = []
        fetcher, _r_calls = sequence_fetcher([{ status: 200, body: JSON.generate(doc) }])
        error = assert_raises(Runewarp::Error, label) do
          Runewarp::NpmPublish.publish!(
            version: VERSION,
            tarball_path: tarball,
            expected_sha256: SHA256,
            expected_integrity: INTEGRITY,
            release_commit: RELEASE_COMMIT,
            workflow_commit: WORKFLOW_COMMIT,
            repository: REPOSITORY,
            registry_url: REGISTRY,
            step_summary_path: summary_path,
            attestation_verifier: verifier,
            http_fetcher: fetcher,
            publisher: ->(**kwargs) { publish_calls << kwargs },
            lost_reply_delay_seconds: 0
          )
        end
        assert_match(pattern, error.message, label)
        assert_empty(publish_calls, "#{label} must refuse before calling npm publish")
        assert_includes(File.read(summary_path, encoding: "utf-8"), "Failed")
      end
    end
  end

  def test_publish_recovers_cleanly_after_lost_reply_when_verified_version_appears
    Dir.mktmpdir("npm-publish-lost-reply-ok") do |dir|
      tarball = write_tarball(dir)
      summary_path = File.join(dir, "step-summary.md")
      att_url = "#{REGISTRY}/-/npm/v1/attestations/runewarp@#{VERSION}"
      verifier, _v_calls = passing_attestation_verifier
      absent_doc = JSON.generate(packument(latest: "0.3.0", versions: { "0.3.0" => version_entry(version: "0.3.0", integrity: OTHER_INTEGRITY) }))
      published_doc = JSON.generate(packument(
                                      latest: VERSION,
                                      versions: {
                                        "0.3.0" => version_entry(version: "0.3.0", integrity: OTHER_INTEGRITY),
                                        VERSION => version_entry(version: VERSION, integrity: INTEGRITY, attestations_url: att_url)
                                      }
                                    ))
      fetcher, _r_calls = sequence_fetcher(
        [
          { status: 200, body: absent_doc },
          { status: 200, body: absent_doc },
          { status: 200, body: published_doc }
        ],
        att_url => { status: 200, body: JSON.generate(provenance_bundle) }
      )
      publish_calls = []
      publisher = lambda do |**kwargs|
        publish_calls << kwargs
        Runewarp::Core.die("socket hang up during npm publish")
      end

      result = with_pinned_toolchain_shims(dir) do
        Runewarp::NpmPublish.publish!(
          version: VERSION,
          tarball_path: tarball,
          expected_sha256: SHA256,
          expected_integrity: INTEGRITY,
          release_commit: RELEASE_COMMIT,
          workflow_commit: WORKFLOW_COMMIT,
          repository: REPOSITORY,
          registry_url: REGISTRY,
          step_summary_path: summary_path,
          attestation_verifier: verifier,
          http_fetcher: fetcher,
          publisher: publisher,
          lost_reply_attempts: 3,
          lost_reply_delay_seconds: 0,
          stdout: StringIO.new,
          stderr: StringIO.new
        )
      end

      assert_equal(1, publish_calls.length, "lost reply must never blindly call npm publish twice")
      assert_equal(:recovered_after_ambiguous_publish, result[:outcome])
      assert_equal("refs/tags/v#{VERSION}", result[:provenance_ref])
      assert_includes(File.read(summary_path, encoding: "utf-8"), "recovered_after_ambiguous_publish")
    end
  end

  def test_publish_lost_reply_fails_closed_on_conflict_bad_provenance_or_still_absent
    Dir.mktmpdir("npm-publish-lost-reply-fail") do |dir|
      tarball = write_tarball(dir)
      verifier, _v_calls = passing_attestation_verifier
      absent_doc = JSON.generate(packument(latest: "0.3.0", versions: { "0.3.0" => version_entry(version: "0.3.0", integrity: OTHER_INTEGRITY) }))
      conflict_doc = JSON.generate(packument(latest: VERSION, versions: { VERSION => version_entry(version: VERSION, integrity: OTHER_INTEGRITY) }))
      no_prov_doc = JSON.generate(packument(latest: VERSION, versions: { VERSION => version_entry(version: VERSION, integrity: INTEGRITY) }))

      [
        ["conflicting integrity after lost reply", [
          { status: 200, body: absent_doc },
          { status: 200, body: conflict_doc }
        ], /conflicting npm package/i],
        ["missing provenance after lost reply", [
          { status: 200, body: absent_doc },
          { status: 200, body: no_prov_doc }
        ], /provenance/i],
        ["still absent after lost reply", [
          { status: 200, body: absent_doc },
          { status: 200, body: absent_doc },
          { status: 200, body: absent_doc }
        ], /inspect npmjs\.org/i]
      ].each do |label, responses, pattern|
        publish_calls = []
        fetcher, _r_calls = sequence_fetcher(responses)
        publisher = lambda do |**kwargs|
          publish_calls << kwargs
          Runewarp::Core.die("ETIMEDOUT")
        end

        error = with_pinned_toolchain_shims(dir) do
          assert_raises(Runewarp::Error, label) do
            Runewarp::NpmPublish.publish!(
              version: VERSION,
              tarball_path: tarball,
              expected_sha256: SHA256,
              expected_integrity: INTEGRITY,
              release_commit: RELEASE_COMMIT,
              workflow_commit: WORKFLOW_COMMIT,
              repository: REPOSITORY,
              registry_url: REGISTRY,
              attestation_verifier: verifier,
              http_fetcher: fetcher,
              publisher: publisher,
              lost_reply_attempts: 2,
              lost_reply_delay_seconds: 0
            )
          end
        end
        assert_equal(1, publish_calls.length, "#{label}: must not retry npm publish")
        assert_match(pattern, error.message, label)
      end
    end
  end

  def test_publish_rejects_unpinned_node_version_before_invoking_npm_publish
    Dir.mktmpdir("npm-publish-wrong-node") do |dir|
      tarball = write_tarball(dir)
      verifier, _v_calls = passing_attestation_verifier
      fetcher, _r_calls = sequence_fetcher([{ status: 404, body: "{}" }])
      publish_calls = []

      error = with_pinned_toolchain_shims(dir, node_version: "v24.24.0") do
        assert_raises(Runewarp::Error) do
          Runewarp::NpmPublish.publish!(
            version: VERSION,
            tarball_path: tarball,
            expected_sha256: SHA256,
            expected_integrity: INTEGRITY,
            release_commit: RELEASE_COMMIT,
            workflow_commit: WORKFLOW_COMMIT,
            repository: REPOSITORY,
            registry_url: REGISTRY,
            attestation_verifier: verifier,
            http_fetcher: fetcher,
            publisher: ->(**kwargs) { publish_calls << kwargs },
            lost_reply_delay_seconds: 0
          )
        end
      end

      assert_includes(error.message, "expected node v26.13.0, found v24.24.0")
      assert_empty(publish_calls)
    end
  end

  def test_verify_published_rejects_bad_registry_state_before_installing_or_running_anything
    att_url = "#{REGISTRY}/-/npm/v1/attestations/runewarp@#{VERSION}"
    valid_entry = version_entry(version: VERSION, integrity: INTEGRITY, attestations_url: att_url)

    cases = [
      ["wrong package name", packument(name: "evil", latest: VERSION, versions: { VERSION => valid_entry }), /expected "runewarp"/i],
      ["wrong version entry name", packument(latest: VERSION, versions: { VERSION => version_entry(version: VERSION, name: "evil", integrity: INTEGRITY, attestations_url: att_url) }), /package identity/i],
      ["wrong version entry version", packument(latest: VERSION, versions: { VERSION => version_entry(version: "0.4.1", integrity: INTEGRITY, attestations_url: att_url) }), /version/i],
      ["wrong owner", packument(latest: VERSION, maintainers: [{ "name" => "someone-else" }], versions: { VERSION => valid_entry }), /owner/i],
      ["missing maintainers", packument(latest: VERSION, maintainers: nil, versions: { VERSION => valid_entry }), /owner/i],
      ["wrong integrity", packument(latest: VERSION, versions: { VERSION => version_entry(version: VERSION, integrity: OTHER_INTEGRITY, attestations_url: att_url) }), /conflicting npm package/i],
      ["missing provenance", packument(latest: VERSION, versions: { VERSION => version_entry(version: VERSION, integrity: INTEGRITY) }), /provenance/i],
      ["stale latest", packument(latest: "0.3.0", versions: { VERSION => valid_entry }), /latest/i]
    ]

    cases.each do |label, doc, pattern|
      smoke_calls = []
      fetcher, _r_calls = sequence_fetcher(
        [{ status: 200, body: JSON.generate(doc) }],
        att_url => { status: 200, body: JSON.generate(provenance_bundle) }
      )
      error = assert_raises(Runewarp::Error, "expected #{label} to fail") do
        Runewarp::NpmPublish.verify_published!(
          version: VERSION,
          integrity: INTEGRITY,
          expected_owner: EXPECTED_OWNER,
          repository: REPOSITORY,
          registry_url: REGISTRY,
          http_fetcher: fetcher,
          smoke_runner: ->(**kwargs) { smoke_calls << kwargs },
          poll_attempts: 1,
          poll_delay_seconds: 0
        )
      end
      assert_match(pattern, error.message, label)
      assert_empty(smoke_calls, "#{label} must fail BEFORE running any install or smoke")
    end
  end

  def test_verify_published_polls_propagation_and_runs_exact_and_bare_or_skips_bare_on_newer_latest
    Dir.mktmpdir("npm-verify-published") do |dir|
      att_url = "#{REGISTRY}/-/npm/v1/attestations/runewarp@#{VERSION}"
      absent_doc = JSON.generate(packument(latest: "0.3.0", versions: { "0.3.0" => version_entry(version: "0.3.0", integrity: OTHER_INTEGRITY) }))
      live_doc = JSON.generate(packument(
                                 latest: VERSION,
                                 versions: { VERSION => version_entry(version: VERSION, integrity: INTEGRITY, attestations_url: att_url) }
                               ))
      fetcher, _r_calls = sequence_fetcher(
        [
          { status: 200, body: absent_doc },
          { status: 200, body: live_doc }
        ],
        att_url => { status: 200, body: JSON.generate(provenance_bundle) }
      )
      smoke_calls = []
      summary_path = File.join(dir, "summary-exact-and-bare.md")

      result = Runewarp::NpmPublish.verify_published!(
        version: VERSION,
        integrity: INTEGRITY,
        expected_owner: EXPECTED_OWNER,
        repository: REPOSITORY,
        registry_url: REGISTRY,
        step_summary_path: summary_path,
        http_fetcher: fetcher,
        smoke_runner: ->(spec:, version:, registry_url:, full_cli_checks:) { smoke_calls << { spec: spec, version: version, registry_url: registry_url, full_cli_checks: full_cli_checks } },
        poll_attempts: 3,
        poll_delay_seconds: 0,
        stdout: StringIO.new,
        stderr: StringIO.new
      )

      assert_equal("passed", result[:exact_smoke])
      assert_equal("passed", result[:bare_smoke])
      assert_equal(
        [
          { spec: "runewarp@0.4.0", version: "0.4.0", registry_url: REGISTRY, full_cli_checks: true },
          { spec: "runewarp", version: "0.4.0", registry_url: REGISTRY, full_cli_checks: false }
        ],
        smoke_calls
      )
      summary = File.read(summary_path, encoding: "utf-8")
      assert_includes(summary, EXPECTED_OWNER)
      assert_includes(summary, INTEGRITY)
      assert_includes(summary, "runewarp@0.4.0")

      # When latest is already on a newer version (historical recovery), skip bare smoke cleanly.
      newer_doc = JSON.generate(packument(
                                  latest: "0.4.1",
                                  versions: {
                                    VERSION => version_entry(version: VERSION, integrity: INTEGRITY, attestations_url: att_url),
                                    "0.4.1" => version_entry(version: "0.4.1", integrity: OTHER_INTEGRITY)
                                  }
                                ))
      fetcher2, _r2 = sequence_fetcher(
        [{ status: 200, body: newer_doc }],
        att_url => { status: 200, body: JSON.generate(provenance_bundle(workflow_ref: "refs/heads/main")) }
      )
      smoke_calls2 = []
      summary_path2 = File.join(dir, "summary-newer-latest.md")
      result2 = Runewarp::NpmPublish.verify_published!(
        version: VERSION,
        integrity: INTEGRITY,
        expected_owner: EXPECTED_OWNER,
        repository: REPOSITORY,
        registry_url: REGISTRY,
        step_summary_path: summary_path2,
        http_fetcher: fetcher2,
        smoke_runner: ->(spec:, version:, registry_url:, full_cli_checks:) { smoke_calls2 << { spec: spec, version: version, registry_url: registry_url, full_cli_checks: full_cli_checks } },
        poll_attempts: 1,
        poll_delay_seconds: 0,
        stdout: StringIO.new,
        stderr: StringIO.new
      )

      assert_equal("passed", result2[:exact_smoke])
      assert_includes(result2[:bare_smoke], "skipped")
      assert_includes(result2[:bare_smoke], "0.4.1")
      assert_equal(1, smoke_calls2.length)
      assert_equal("runewarp@0.4.0", smoke_calls2.first[:spec])
      assert_includes(File.read(summary_path2, encoding: "utf-8"), "0.4.1")
    end
  end

  def test_clean_cache_smoke_installs_with_ignore_scripts_audits_signatures_and_probes_cli
    Dir.mktmpdir("npm-clean-smoke-test") do |dir|
      fake_bin = File.join(dir, "bin")
      Dir.mkdir(fake_bin)
      log_path = File.join(dir, "invocations.jsonl")
      fail_signatures_flag = File.join(dir, "fail-signatures")

      File.write(File.join(fake_bin, "node"), <<~'SH')
        #!/bin/sh
        if [ "$1" = "--version" ]; then
          printf 'v26.13.0\n'
          exit 0
        fi
        printf 'unexpected node args: %s\n' "$*" >&2
        exit 1
      SH
      File.chmod(0o755, File.join(fake_bin, "node"))

      File.write(File.join(fake_bin, "npm"), <<~RUBY)
        #!/usr/bin/env ruby
        require "fileutils"
        require "json"
        if ARGV == ["--version"]
          puts "11.20.0"
          exit 0
        end
        File.open(#{log_path.inspect}, "a") do |f|
          f.puts(JSON.generate(
            cmd: "npm",
            argv: ARGV,
            cwd: Dir.pwd,
            home: ENV["HOME"],
            cache: ENV["npm_config_cache"],
            ignore_scripts: ENV["npm_config_ignore_scripts"],
            prefer_online: ENV["npm_config_prefer_online"],
            registry: ENV["npm_config_registry"],
            npm_token: ENV["NPM_TOKEN"],
            node_auth_token: ENV["NODE_AUTH_TOKEN"]
          ))
        end
        if ARGV[0] == "install"
          FileUtils.mkdir_p("node_modules/runewarp")
          FileUtils.mkdir_p("node_modules/.bin")
          launcher = File.expand_path("node_modules/runewarp/runewarp")
          File.write(launcher, <<~'SH')
            #!/bin/sh
            if [ "$1" = "--version" ]; then
              printf 'runewarp 0.4.0\\n'
            elif [ "$1" = "--help" ]; then
              printf 'Usage: runewarp [OPTIONS]\\n'
            elif [ "$1" = "run" ] && [ "$2" = "--help" ]; then
              printf 'Usage: runewarp run [OPTIONS]\\n'
            else
              printf 'unknown command: %s\\n' "$1" >&2
              exit 2
            fi
          SH
          File.chmod(0o755, launcher)
          File.symlink("../runewarp/runewarp", "node_modules/.bin/runewarp")
        elsif ARGV == ["audit", "signatures"]
          if File.exist?(#{fail_signatures_flag.inspect})
            warn "signature verification failed"
            exit 1
          end
          puts "audited 1 package, 1 verified registry signature, 1 verified attestation"
        else
          warn "unexpected npm args: \#{ARGV.inspect}"
          exit 1
        end
      RUBY
      File.chmod(0o755, File.join(fake_bin, "npm"))

      File.write(File.join(fake_bin, "npx"), <<~RUBY)
        #!/usr/bin/env ruby
        require "json"
        File.open(#{log_path.inspect}, "a") do |f|
          f.puts(JSON.generate(cmd: "npx", argv: ARGV, cwd: Dir.pwd, home: ENV["HOME"]))
        end
        idx = ARGV.index("--")
        rest = idx ? ARGV[(idx + 1)..] : ARGV
        abort "unexpected npx command: \#{rest.inspect}" unless rest.first == "runewarp"
        exec(File.expand_path("node_modules/.bin/runewarp"), *rest[1..])
      RUBY
      File.chmod(0o755, File.join(fake_bin, "npx"))

      old_path = ENV["PATH"]
      old_token = ENV["NPM_TOKEN"]
      old_node_token = ENV["NODE_AUTH_TOKEN"]
      ENV["PATH"] = "#{fake_bin}:#{old_path}"
      ENV["NPM_TOKEN"] = "must-be-stripped"
      ENV["NODE_AUTH_TOKEN"] = "must-be-stripped"

      Runewarp::NpmPublish.run_clean_cache_smoke!(
        spec: "runewarp@0.4.0",
        version: "0.4.0",
        registry_url: REGISTRY,
        full_cli_checks: true
      )

      entries = File.readlines(log_path, chomp: true).map { |line| JSON.parse(line) }
      assert_equal(%w[npm npm npx], entries.map { |e| e["cmd"] })
      install_call = entries[0]
      assert_equal(["install", "--ignore-scripts", "--prefer-online", "--no-audit", "--no-fund", "runewarp@0.4.0"], install_call["argv"])
      assert_equal("true", install_call["ignore_scripts"])
      assert_equal("true", install_call["prefer_online"])
      assert_equal(REGISTRY, install_call["registry"])
      assert_nil(install_call["npm_token"])
      assert_nil(install_call["node_auth_token"])
      assert(install_call["cache"].start_with?(install_call["home"]), "npm cache must stay inside fresh HOME")

      audit_call = entries[1]
      assert_equal(["audit", "signatures"], audit_call["argv"])

      npx_call = entries[2]
      assert_equal(["--yes=false", "--", "runewarp", "--version"], npx_call["argv"])

      # Failing `npm audit signatures` fails the smoke immediately.
      File.write(fail_signatures_flag, "1")
      error = assert_raises(Runewarp::Error) do
        Runewarp::NpmPublish.run_clean_cache_smoke!(
          spec: "runewarp@0.4.0",
          version: "0.4.0",
          registry_url: REGISTRY,
          full_cli_checks: true
        )
      end
      assert_includes(error.message, "signature verification failed")
    ensure
      ENV["PATH"] = old_path if old_path
      old_token.nil? ? ENV.delete("NPM_TOKEN") : ENV["NPM_TOKEN"] = old_token
      old_node_token.nil? ? ENV.delete("NODE_AUTH_TOKEN") : ENV["NODE_AUTH_TOKEN"] = old_node_token
    end
  end

  def test_cli_validates_modes_and_rejects_pre_0_4_before_contacting_services
    result = run_command("./scripts/publish-npm-package", "--version", VERSION, "--repo-root", REPO_ROOT)
    refute(result.success?)
    assert_includes(result.stderr, "usage:")

    result = run_command("./scripts/publish-npm-package", "--prepare", "--dry-run", "--version", VERSION, "--repo-root", REPO_ROOT)
    refute(result.success?)
    assert_includes(result.stderr, "exactly one mode")

    result = run_command(
      "./scripts/publish-npm-package",
      "--publish",
      "--version", "0.3.0",
      "--tarball", "/nonexistent/runewarp-0.3.0.tgz",
      "--sha256", SHA256,
      "--integrity", INTEGRITY,
      "--commit", RELEASE_COMMIT,
      "--workflow-commit", WORKFLOW_COMMIT
    )
    refute(result.success?)
    assert_includes(result.stderr, "0.4.0")

    result = run_command(
      "./scripts/publish-npm-package",
      "--verify-published",
      "--version", "0.3.0",
      "--integrity", INTEGRITY,
      "--expected-owner", EXPECTED_OWNER
    )
    refute(result.success?)
    assert_includes(result.stderr, "0.4.0")
  end
end
