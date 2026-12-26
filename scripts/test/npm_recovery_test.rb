# frozen_string_literal: true

require_relative "support/test_helper"
require_relative "../lib/runewarp"
require_relative "../lib/runewarp/npm_recovery"
require "base64"
require "digest"
require "json"
require "socket"

class NpmRecoveryTest < Minitest::Test
  REPOSITORY = "runewarp/runewarp"
  REGISTRY = "https://registry.npmjs.org"
  VERSION = "0.4.0"
  TARBALL_BYTES = "deterministic-runewarp-npm-tarball-fixture"
  SHA256 = Digest::SHA256.hexdigest(TARBALL_BYTES)
  SHA512_HEX = Digest::SHA512.hexdigest(TARBALL_BYTES)
  INTEGRITY = "sha512-#{Digest::SHA512.base64digest(TARBALL_BYTES)}".freeze
  OTHER_INTEGRITY = "sha512-#{Digest::SHA512.base64digest('different-tarball-bytes')}".freeze
  WORKFLOW_COMMIT = "1" * 40
  RELEASE_COMMIT = "2" * 40

  def provenance_bundle(version: VERSION, sha512_hex: SHA512_HEX, repo: REPOSITORY,
                        workflow_path: ".github/workflows/publish.yml",
                        workflow_ref: "refs/tags/v#{version}",
                        builder_id: "https://github.com/actions/runner/github-hosted",
                        include_verification_material: true,
                        signatures: [{ "sig" => "ZmFrZS1zaWc=" }])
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
    envelope = {
      "payloadType" => "application/vnd.in-toto+json",
      "payload" => Base64.strict_encode64(JSON.generate(statement))
    }
    envelope["signatures"] = signatures unless signatures.nil?
    bundle = {
      "mediaType" => "application/vnd.dev.sigstore.bundle+json;version=0.1",
      "dsseEnvelope" => envelope
    }
    bundle["verificationMaterial"] = { "certificate" => { "rawBytes" => "ZmFrZQ==" } } if include_verification_material
    {
      "attestations" => [
        {
          "predicateType" => "https://slsa.dev/provenance/v1",
          "bundle" => bundle
        }
      ]
    }
  end

  def packument(versions:, latest: nil)
    dist_tags = {}
    dist_tags["latest"] = latest unless latest.nil?
    {
      "name" => "runewarp",
      "dist-tags" => dist_tags,
      "versions" => versions
    }
  end

  def version_entry(version:, integrity:, attestations_url: nil, predicate_type: "https://slsa.dev/provenance/v1")
    dist = { "integrity" => integrity }
    if attestations_url
      dist["attestations"] = {
        "url" => attestations_url,
        "provenance" => { "predicateType" => predicate_type }
      }
    end
    { "name" => "runewarp", "version" => version, "dist" => dist }
  end

  def fixture_fetcher(responses)
    calls = []
    fetcher = lambda do |uri|
      calls << uri.to_s
      response = responses[uri.to_s]
      response || { status: 404, body: '{"error":"Not found"}' }
    end
    [fetcher, calls]
  end

  def test_inspect_registry_absent_when_package_returns_404
    fetcher, calls = fixture_fetcher({})

    result = Runewarp::NpmRecovery.inspect_registry!(
      version: VERSION,
      integrity: INTEGRITY,
      repository: REPOSITORY,
      registry_url: REGISTRY,
      http_fetcher: fetcher
    )

    assert_equal(["#{REGISTRY}/runewarp"], calls)
    assert_equal(:absent, result[:state])
    assert_nil(result[:latest])
    assert_equal(:absent, result[:latest_status])
    assert_equal(:publish_latest, result[:next_action])
    assert_includes(result[:next_action_summary], "runewarp@0.4.0")
    assert_includes(result[:next_action_summary], "latest")
  end

  def test_inspect_registry_absent_when_only_0_3_0_exists
    body = JSON.generate(packument(
                           latest: "0.3.0",
                           versions: { "0.3.0" => version_entry(version: "0.3.0", integrity: OTHER_INTEGRITY) }
                         ))
    fetcher, calls = fixture_fetcher("#{REGISTRY}/runewarp" => { status: 200, body: body })

    # Also verify passing a full package URL does not double /runewarp/runewarp.
    result = Runewarp::NpmRecovery.inspect_registry!(
      version: VERSION,
      integrity: INTEGRITY,
      repository: REPOSITORY,
      registry_url: "#{REGISTRY}/runewarp",
      http_fetcher: fetcher
    )

    assert_equal(["#{REGISTRY}/runewarp"], calls)
    assert_equal(:absent, result[:state])
    assert_equal("0.3.0", result[:latest])
    assert_equal(:older, result[:latest_status])
    assert_equal(:publish_latest, result[:next_action])
  end

  def test_inspect_registry_matching_with_valid_provenance_and_matching_latest
    att_url = "#{REGISTRY}/-/npm/v1/attestations/runewarp@#{VERSION}"
    body = JSON.generate(packument(
                           latest: VERSION,
                           versions: {
                             "0.3.0" => version_entry(version: "0.3.0", integrity: OTHER_INTEGRITY),
                             VERSION => version_entry(version: VERSION, integrity: INTEGRITY, attestations_url: att_url)
                           }
                         ))
    fetcher, calls = fixture_fetcher(
      "#{REGISTRY}/runewarp" => { status: 200, body: body },
      att_url => { status: 200, body: JSON.generate(provenance_bundle) }
    )

    result = Runewarp::NpmRecovery.inspect_registry!(
      version: VERSION,
      integrity: INTEGRITY,
      repository: REPOSITORY,
      registry_url: REGISTRY,
      http_fetcher: fetcher
    )

    assert_equal(["#{REGISTRY}/runewarp", att_url], calls)
    assert_equal(:matching, result[:state])
    assert_equal(VERSION, result[:latest])
    assert_equal(:matches, result[:latest_status])
    assert_equal(:noop_verify, result[:next_action])
    assert_equal("refs/tags/v0.4.0", result[:provenance_ref])
    assert_includes(result[:next_action_summary], "no-op")
    assert_includes(result[:next_action_summary], "post-publish verification")
  end

  def test_inspect_registry_matching_with_main_dispatch_provenance_and_newer_latest
    att_url = "#{REGISTRY}/-/npm/v1/attestations/runewarp@#{VERSION}"
    body = JSON.generate(packument(
                           latest: "0.4.1",
                           versions: {
                             VERSION => version_entry(version: VERSION, integrity: INTEGRITY, attestations_url: att_url),
                             "0.4.1" => version_entry(version: "0.4.1", integrity: OTHER_INTEGRITY)
                           }
                         ))
    fetcher, _calls = fixture_fetcher(
      "#{REGISTRY}/runewarp" => { status: 200, body: body },
      att_url => { status: 200, body: JSON.generate(provenance_bundle(workflow_ref: "refs/heads/main")) }
    )

    result = Runewarp::NpmRecovery.inspect_registry!(
      version: VERSION,
      integrity: INTEGRITY,
      repository: REPOSITORY,
      registry_url: REGISTRY,
      http_fetcher: fetcher
    )

    assert_equal(:matching, result[:state])
    assert_equal("0.4.1", result[:latest])
    assert_equal(:newer, result[:latest_status])
    assert_equal(:noop_verify, result[:next_action])
    assert_equal("refs/heads/main", result[:provenance_ref])
    assert_includes(result[:next_action_summary], "newer version 0.4.1")
  end

  def test_inspect_registry_fails_closed_when_matching_integrity_lacks_provenance
    body = JSON.generate(packument(
                           latest: VERSION,
                           versions: { VERSION => version_entry(version: VERSION, integrity: INTEGRITY) }
                         ))
    fetcher, _calls = fixture_fetcher("#{REGISTRY}/runewarp" => { status: 200, body: body })

    error = assert_raises(Runewarp::Error) do
      Runewarp::NpmRecovery.inspect_registry!(
        version: VERSION,
        integrity: INTEGRITY,
        repository: REPOSITORY,
        registry_url: REGISTRY,
        http_fetcher: fetcher
      )
    end

    assert_includes(error.message, "provenance")
    assert_match(/never overwrite or unpublish/i, error.message)
  end

  def test_inspect_registry_fails_closed_on_invalid_provenance_details
    att_url = "#{REGISTRY}/-/npm/v1/attestations/runewarp@#{VERSION}"
    base_packument = lambda do |url: att_url|
      JSON.generate(packument(
                      latest: VERSION,
                      versions: { VERSION => version_entry(version: VERSION, integrity: INTEGRITY, attestations_url: url) }
                    ))
    end

    invalid_cases = [
      ["cross-origin attestation URL", base_packument.call(url: "https://evil.example/att"), provenance_bundle],
      ["wrong workflow path", base_packument.call, provenance_bundle(workflow_path: ".github/workflows/ci.yml")],
      ["wrong repository", base_packument.call, provenance_bundle(repo: "other/runewarp")],
      ["wrong ref", base_packument.call, provenance_bundle(workflow_ref: "refs/heads/feature")],
      ["wrong subject sha512", base_packument.call, provenance_bundle(sha512_hex: "0" * 128)],
      ["self-hosted builder", base_packument.call, provenance_bundle(builder_id: "https://github.com/actions/runner/self-hosted")],
      ["missing dsse signatures", base_packument.call, provenance_bundle(signatures: nil)],
      ["empty dsse signatures", base_packument.call, provenance_bundle(signatures: [])],
      ["blank dsse signature", base_packument.call, provenance_bundle(signatures: [{ "sig" => "" }])],
      ["missing verificationMaterial", base_packument.call, provenance_bundle(include_verification_material: false)]
    ]

    invalid_cases.each do |label, pack_body, bundle_payload|
      fetcher, _calls = fixture_fetcher(
        "#{REGISTRY}/runewarp" => { status: 200, body: pack_body },
        att_url => { status: 200, body: JSON.generate(bundle_payload) }
      )
      error = assert_raises(Runewarp::Error, "expected #{label} to fail closed") do
        Runewarp::NpmRecovery.inspect_registry!(
          version: VERSION,
          integrity: INTEGRITY,
          repository: REPOSITORY,
          registry_url: REGISTRY,
          http_fetcher: fetcher
        )
      end
      assert_includes(error.message, "provenance", label)
    end
  end

  def test_inspect_registry_fails_closed_when_matching_version_has_stale_latest
    att_url = "#{REGISTRY}/-/npm/v1/attestations/runewarp@#{VERSION}"
    body = JSON.generate(packument(
                           latest: "0.3.0",
                           versions: {
                             "0.3.0" => version_entry(version: "0.3.0", integrity: OTHER_INTEGRITY),
                             VERSION => version_entry(version: VERSION, integrity: INTEGRITY, attestations_url: att_url)
                           }
                         ))
    fetcher, _calls = fixture_fetcher(
      "#{REGISTRY}/runewarp" => { status: 200, body: body },
      att_url => { status: 200, body: JSON.generate(provenance_bundle) }
    )

    error = assert_raises(Runewarp::Error) do
      Runewarp::NpmRecovery.inspect_registry!(
        version: VERSION,
        integrity: INTEGRITY,
        repository: REPOSITORY,
        registry_url: REGISTRY,
        http_fetcher: fetcher
      )
    end

    assert_includes(error.message, "latest")
    assert_includes(error.message, "0.3.0")
  end

  def test_inspect_registry_fails_closed_on_conflicting_integrity
    body = JSON.generate(packument(
                           latest: VERSION,
                           versions: { VERSION => version_entry(version: VERSION, integrity: OTHER_INTEGRITY) }
                         ))
    fetcher, _calls = fixture_fetcher("#{REGISTRY}/runewarp" => { status: 200, body: body })

    error = assert_raises(Runewarp::Error) do
      Runewarp::NpmRecovery.inspect_registry!(
        version: VERSION,
        integrity: INTEGRITY,
        repository: REPOSITORY,
        registry_url: REGISTRY,
        http_fetcher: fetcher
      )
    end

    assert_includes(error.message, INTEGRITY)
    assert_includes(error.message, OTHER_INTEGRITY)
    assert_match(/never overwrite, unpublish, or silently bump/i, error.message)
  end

  def test_inspect_registry_refuses_stale_write_when_newer_latest_exists
    body = JSON.generate(packument(
                           latest: "0.4.1",
                           versions: { "0.4.1" => version_entry(version: "0.4.1", integrity: OTHER_INTEGRITY) }
                         ))
    fetcher, _calls = fixture_fetcher("#{REGISTRY}/runewarp" => { status: 200, body: body })

    error = assert_raises(Runewarp::Error) do
      Runewarp::NpmRecovery.inspect_registry!(
        version: VERSION,
        integrity: INTEGRITY,
        repository: REPOSITORY,
        registry_url: REGISTRY,
        http_fetcher: fetcher
      )
    end

    assert_includes(error.message, "0.4.1")
    assert_includes(error.message, "latest")
    assert_includes(error.message, "backwards")
  end

  def test_inspect_registry_refuses_stale_write_when_newer_version_exists_in_versions
    body = JSON.generate(packument(
                           latest: "0.3.0",
                           versions: {
                             "0.3.0" => version_entry(version: "0.3.0", integrity: OTHER_INTEGRITY),
                             "0.5.0" => version_entry(version: "0.5.0", integrity: OTHER_INTEGRITY)
                           }
                         ))
    fetcher, _calls = fixture_fetcher("#{REGISTRY}/runewarp" => { status: 200, body: body })

    error = assert_raises(Runewarp::Error) do
      Runewarp::NpmRecovery.inspect_registry!(
        version: VERSION,
        integrity: INTEGRITY,
        repository: REPOSITORY,
        registry_url: REGISTRY,
        http_fetcher: fetcher
      )
    end

    assert_includes(error.message, "0.5.0")
    assert_includes(error.message, "backwards")
  end

  def test_inspect_registry_fails_closed_on_malformed_http_200_metadata
    malformed_payloads = {
      "empty object" => {},
      "error object without name" => { "error" => "upstream hiccup" },
      "missing versions (unpublished tombstone)" => { "name" => "runewarp", "dist-tags" => {}, "time" => { "unpublished" => {} } },
      "non-hash versions" => { "name" => "runewarp", "dist-tags" => {}, "versions" => [] },
      "missing dist-tags" => { "name" => "runewarp", "versions" => {} },
      "non-hash dist-tags" => { "name" => "runewarp", "dist-tags" => [], "versions" => {} },
      "null version entry" => { "name" => "runewarp", "dist-tags" => { "latest" => "0.3.0" }, "versions" => { VERSION => nil } },
      "latest points at absent target" => { "name" => "runewarp", "dist-tags" => { "latest" => VERSION }, "versions" => { "0.3.0" => version_entry(version: "0.3.0", integrity: OTHER_INTEGRITY) } },
      "non-semver key in versions" => { "name" => "runewarp", "dist-tags" => { "latest" => "0.3.0" }, "versions" => { "not-a-semver" => {} } }
    }

    malformed_payloads.each do |label, payload|
      fetcher, _calls = fixture_fetcher("#{REGISTRY}/runewarp" => { status: 200, body: JSON.generate(payload) })
      assert_raises(Runewarp::Error, "expected #{label} to fail closed") do
        Runewarp::NpmRecovery.inspect_registry!(
          version: VERSION,
          integrity: INTEGRITY,
          repository: REPOSITORY,
          registry_url: REGISTRY,
          http_fetcher: fetcher
        )
      end
    end
  end

  def test_inspect_registry_rejects_pre_0_4_before_contacting_registry
    fetcher, calls = fixture_fetcher({})

    error = assert_raises(Runewarp::Error) do
      Runewarp::NpmRecovery.inspect_registry!(
        version: "0.3.0",
        integrity: INTEGRITY,
        repository: REPOSITORY,
        registry_url: REGISTRY,
        http_fetcher: fetcher
      )
    end

    assert_includes(error.message, "0.4.0")
    assert_includes(error.message, "0.3.0")
    assert_empty(calls, "pre-0.4 release must fail before contacting the registry")
  end

  def test_default_http_fetcher_uses_read_only_get_without_auth_headers
    received_requests = []
    server = TCPServer.new("127.0.0.1", 0)
    port = server.addr[1]
    body = JSON.generate(packument(
                           latest: "0.3.0",
                           versions: { "0.3.0" => version_entry(version: "0.3.0", integrity: OTHER_INTEGRITY) }
                         ))
    thread = Thread.new do
      socket = server.accept
      lines = []
      while (line = socket.gets)
        lines << line
        break if line == "\r\n"
      end
      received_requests << lines.join
      socket.write("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: #{body.bytesize}\r\nConnection: close\r\n\r\n#{body}")
      socket.close
    end

    old_npm_token = ENV["NPM_TOKEN"]
    old_node_auth = ENV["NODE_AUTH_TOKEN"]
    ENV["NPM_TOKEN"] = "should-never-be-sent"
    ENV["NODE_AUTH_TOKEN"] = "should-never-be-sent"
    result = Runewarp::NpmRecovery.inspect_registry!(
      version: VERSION,
      integrity: INTEGRITY,
      repository: REPOSITORY,
      registry_url: "http://127.0.0.1:#{port}"
    )
    thread.join

    assert_equal(:absent, result[:state])
    assert_equal(1, received_requests.length)
    assert_match(%r{\AGET /runewarp HTTP/1\.1\r\n}, received_requests.first)
    refute_match(/authorization:/i, received_requests.first)
    refute_includes(received_requests.first, "should-never-be-sent")
  ensure
    server&.close
    ENV["NPM_TOKEN"] = old_npm_token
    ENV["NODE_AUTH_TOKEN"] = old_node_auth
  end

  def test_dry_run_records_distinct_workflow_and_release_commits_and_step_summary
    Dir.mktmpdir("npm-recovery-summary") do |dir|
      summary_path = File.join(dir, "step-summary.md")
      fetcher, _calls = fixture_fetcher({})
      rebuilder = lambda do |version:, out:, repo_root:, repository:, expected_commit:, emit_json:|
        assert_equal(VERSION, version)
        assert_equal("/tmp/release-source", repo_root)
        assert_equal(REPOSITORY, repository)
        assert_equal(RELEASE_COMMIT, expected_commit)
        assert_equal(false, emit_json)
        {
          filename: "runewarp-#{version}.tgz",
          packed: 1234,
          unpacked: 5678,
          sha256: SHA256,
          integrity: INTEGRITY,
          version: version,
          tag: "v#{version}",
          commit: RELEASE_COMMIT,
          path: File.join(out, "runewarp-#{version}.tgz")
        }
      end

      out_io = StringIO.new
      err_io = StringIO.new
      result = Runewarp::NpmRecovery.dry_run!(
        version: VERSION,
        repo_root: "/tmp/release-source",
        repository: REPOSITORY,
        workflow_commit: WORKFLOW_COMMIT,
        expected_commit: RELEASE_COMMIT,
        registry_url: REGISTRY,
        step_summary_path: summary_path,
        http_fetcher: fetcher,
        rebuilder: rebuilder,
        stdout: out_io,
        stderr: err_io
      )

      assert_equal(WORKFLOW_COMMIT, result[:workflow_commit])
      assert_equal(RELEASE_COMMIT, result[:release_commit])
      assert_equal(false, result[:workflow_matches_release])
      assert_equal(:absent, result[:registry_state])
      assert_equal(:publish_latest, result[:next_action])

      json_out = JSON.parse(out_io.string)
      assert_equal(WORKFLOW_COMMIT, json_out["workflow_commit"])
      assert_equal(RELEASE_COMMIT, json_out["release_commit"])
      assert_equal(INTEGRITY, json_out["integrity"])
      assert_equal("publish_latest", json_out["next_action"])

      summary = File.read(summary_path, encoding: "utf-8")
      assert_includes(summary, WORKFLOW_COMMIT)
      assert_includes(summary, RELEASE_COMMIT)
      assert_includes(summary, INTEGRITY)
      assert_includes(summary, "publish_latest")
      assert_includes(summary, "No registry write")
    end
  end

  def test_dry_run_records_failure_in_step_summary_on_conflicting_registry_state
    Dir.mktmpdir("npm-recovery-fail") do |dir|
      summary_path = File.join(dir, "step-summary.md")
      body = JSON.generate(packument(
                             latest: VERSION,
                             versions: { VERSION => version_entry(version: VERSION, integrity: OTHER_INTEGRITY) }
                           ))
      fetcher, _calls = fixture_fetcher("#{REGISTRY}/runewarp" => { status: 200, body: body })
      rebuilder = lambda do |version:, out:, **_kwargs|
        {
          filename: "runewarp-#{version}.tgz", packed: 10, unpacked: 20,
          sha256: SHA256, integrity: INTEGRITY, version: version, tag: "v#{version}",
          commit: RELEASE_COMMIT, path: File.join(out, "runewarp-#{version}.tgz")
        }
      end

      error = assert_raises(Runewarp::Error) do
        Runewarp::NpmRecovery.dry_run!(
          version: VERSION,
          repo_root: "/tmp/release-source",
          repository: REPOSITORY,
          workflow_commit: WORKFLOW_COMMIT,
          registry_url: REGISTRY,
          step_summary_path: summary_path,
          http_fetcher: fetcher,
          rebuilder: rebuilder
        )
      end

      assert_includes(error.message, OTHER_INTEGRITY)
      summary = File.read(summary_path, encoding: "utf-8")
      assert_includes(summary, WORKFLOW_COMMIT)
      assert_includes(summary, RELEASE_COMMIT)
      assert_includes(summary, "Failed")
      assert_includes(summary, OTHER_INTEGRITY)
    end
  end

  def test_cli_requires_explicit_mode_and_rejects_pre_0_4_before_calling_gh
    result = run_command("./scripts/publish-npm-package", "--version", VERSION, "--repo-root", REPO_ROOT)
    refute(result.success?)
    assert_includes(result.stderr, "--dry-run")

    result = run_command("./scripts/publish-npm-package", "--version", "0.3.0", "--repo-root", REPO_ROOT, "--dry-run")
    refute(result.success?)
    assert_includes(result.stderr, "0.4.0")
    assert_includes(result.stderr, "0.3.0")
  end
end
