# frozen_string_literal: true

require "base64"
require "json"
require "net/http"
require "uri"
require_relative "npm_package"

module Runewarp
  # Read-only npm recovery rehearsal: rebuilds and verifies the attested npm tarball
  # from an immutable GitHub Release without workflow artifacts, inspects the public
  # npm registry without credentials, and reports the safe next action.
  module NpmRecovery
    DEFAULT_REGISTRY = "https://registry.npmjs.org"
    PACKAGE_NAME = "runewarp"
    MIN_VERSION = NpmPackage::MIN_VERSION
    PUBLISH_WORKFLOW_PATH = ".github/workflows/publish.yml"
    SLSA_PROVENANCE_V1 = "https://slsa.dev/provenance/v1"
    IN_TOTO_PAYLOAD_TYPE = "application/vnd.in-toto+json"
    GITHUB_HOSTED_BUILDER_ID = "https://github.com/actions/runner/github-hosted"
    SEMVER_PATTERN = /\A(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?\z/

    module_function

    def packument_uri(registry_url, package_name = PACKAGE_NAME)
      raw = registry_url.to_s.strip.sub(%r{/+\z}, "")
      Core.die("npm registry URL is required") if raw.empty?

      uri = URI.parse(raw)
      unless %w[http https].include?(uri.scheme) && !uri.host.to_s.empty?
        Core.die("invalid npm registry URL #{registry_url.inspect}")
      end

      suffix = "/#{package_name}"
      uri.path = "#{uri.path}#{suffix}" unless uri.path.end_with?(suffix)
      uri
    rescue URI::InvalidURIError => error
      Core.die("invalid npm registry URL #{registry_url.inspect}: #{error.message}")
    end

    def default_http_fetcher
      lambda do |uri|
        http = Net::HTTP.new(uri.host, uri.port)
        http.use_ssl = (uri.scheme == "https")
        http.open_timeout = 15
        http.read_timeout = 30
        request = Net::HTTP::Get.new(uri.request_uri)
        request["Accept"] = "application/json"
        request["User-Agent"] = "runewarp-release-automation"
        response = http.request(request)
        { status: response.code.to_i, body: response.body.to_s }
      rescue StandardError => error
        raise error if error.is_a?(Runewarp::Error)

        Core.die("failed to query npm registry #{uri}: #{error.message}")
      end
    end

    def parse_semver(raw)
      match = raw.to_s.match(SEMVER_PATTERN)
      return nil unless match

      prerelease = match[4]&.split(".")
      [match[1].to_i, match[2].to_i, match[3].to_i, prerelease]
    end

    def compare_semver(left, right)
      a = parse_semver(left)
      b = parse_semver(right)
      Core.die("invalid semver version #{left.inspect}") if a.nil?
      Core.die("invalid semver version #{right.inspect}") if b.nil?

      cmp = a[0, 3] <=> b[0, 3]
      return cmp unless cmp.zero?
      return 0 if a[3] == b[3]
      return 1 if a[3].nil?
      return -1 if b[3].nil?

      compare_prerelease(a[3], b[3])
    end

    def compare_prerelease(left_ids, right_ids)
      [left_ids.length, right_ids.length].min.times do |idx|
        a = left_ids[idx]
        b = right_ids[idx]
        next if a == b

        a_num = a.match?(/\A\d+\z/)
        b_num = b.match?(/\A\d+\z/)
        return a.to_i <=> b.to_i if a_num && b_num
        return -1 if a_num
        return 1 if b_num

        return a <=> b
      end
      left_ids.length <=> right_ids.length
    end

    def sha512_hex_from_integrity!(integrity)
      match = integrity.to_s.match(%r{\Asha512-([A-Za-z0-9+/]+=*)\z})
      Core.die("expected sha512 SRI integrity, got #{integrity.inspect}") unless match

      raw = Base64.strict_decode64(match[1])
      Core.die("expected 64-byte sha512 digest in #{integrity.inspect}") unless raw.bytesize == 64

      raw.unpack1("H*")
    rescue ArgumentError => error
      Core.die("invalid base64 in integrity #{integrity.inspect}: #{error.message}")
    end

    def require_supported_version!(version)
      tag = ReleaseMetadata.tag_from_version(version.to_s.strip)
      unless ReleaseContract.since?(version, MIN_VERSION)
        Core.die("npm recovery requires release #{MIN_VERSION} or later; #{tag} is unsupported (0.3.0 is untouched)")
      end
      tag
    end

    def inspect_registry!(version:, integrity:, repository: "runewarp/runewarp", registry_url: DEFAULT_REGISTRY, package_name: PACKAGE_NAME, http_fetcher: nil)
      require_supported_version!(version)
      expected_sha512_hex = sha512_hex_from_integrity!(integrity)
      uri = packument_uri(registry_url, package_name)
      fetcher = http_fetcher || default_http_fetcher

      response = fetcher.call(uri)
      status = response.fetch(:status).to_i
      if status == 404
        return {
          state: :absent,
          latest: nil,
          latest_status: :absent,
          next_action: :publish_latest,
          next_action_summary: "Safe to publish #{package_name}@#{version} as latest (package not yet on registry; dry-run performs no write)."
        }
      end
      unless status == 200
        Core.die("npm registry returned HTTP #{status} for #{uri}")
      end

      payload = parse_json_hash!(response.fetch(:body), "npm registry metadata for #{package_name}")
      unless payload["name"] == package_name
        Core.die("npm registry returned package #{payload['name'].inspect}, expected #{package_name.inspect}")
      end

      dist_tags = payload["dist-tags"]
      Core.die("npm registry metadata for #{package_name} is missing a dist-tags object") unless dist_tags.is_a?(Hash)

      versions = payload["versions"]
      Core.die("npm registry metadata for #{package_name} is missing a versions object") unless versions.is_a?(Hash)

      latest = dist_tags["latest"]

      if versions.key?(version)
        inspect_existing_version!(
          versions[version],
          version: version,
          integrity: integrity,
          expected_sha512_hex: expected_sha512_hex,
          latest: latest,
          repository: repository,
          package_name: package_name,
          registry_uri: uri,
          fetcher: fetcher
        )
      else
        inspect_absent_version!(
          version: version,
          latest: latest,
          versions: versions,
          package_name: package_name
        )
      end
    end

    def inspect_existing_version!(existing, version:, integrity:, expected_sha512_hex:, latest:, repository:, package_name:, registry_uri:, fetcher:)
      Core.die("npm registry entry for #{package_name}@#{version} is malformed") unless existing.is_a?(Hash)

      actual_integrity = existing.dig("dist", "integrity").to_s
      unless actual_integrity == integrity
        actual_display = actual_integrity.empty? ? "(missing)" : actual_integrity
        Core.die(
          "conflicting npm package #{package_name}@#{version}: expected integrity #{integrity}, " \
          "found #{actual_display}. Never overwrite, unpublish, or silently bump; inspect the published tarball and cut a new patch release if needed"
        )
      end

      provenance = verify_ci_provenance!(
        existing,
        version: version,
        integrity: integrity,
        expected_sha512_hex: expected_sha512_hex,
        repository: repository,
        package_name: package_name,
        registry_uri: registry_uri,
        fetcher: fetcher
      )

      if latest.nil? || parse_semver(latest).nil?
        Core.die(
          "npm package #{package_name}@#{version} matches integrity and provenance, but dist-tags.latest is #{latest.inspect}; " \
          "investigate the unexpected dist-tag state before retrying"
        )
      end

      latest_cmp = compare_semver(latest, version)
      if latest_cmp < 0
        Core.die(
          "npm package #{package_name}@#{version} matches integrity and provenance, but dist-tags.latest is behind at #{latest}; " \
          "investigate the unexpected dist-tag state manually"
        )
      end

      latest_status = latest_cmp.zero? ? :matches : :newer
      latest_note = latest_status == :matches ? "latest already points to #{version}" : "latest is already on newer version #{latest}"
      {
        state: :matching,
        latest: latest,
        latest_status: latest_status,
        provenance_ref: provenance[:workflow_ref],
        next_action: :noop_verify,
        next_action_summary: "#{package_name}@#{version} is already published with matching integrity and valid CI provenance (#{latest_note}); idempotent no-op publish followed by post-publish verification."
      }
    end

    def inspect_absent_version!(version:, latest:, versions:, package_name:)
      if !latest.nil? && parse_semver(latest).nil?
        Core.die("npm registry dist-tags.latest has unsupported version #{latest.inspect}")
      end

      if !latest.nil? && compare_semver(latest, version).zero?
        Core.die("npm registry dist-tags.latest points to #{latest}, but versions does not contain #{version}")
      end

      newer_versions = []
      newer_versions << "dist-tags.latest=#{latest}" if !latest.nil? && compare_semver(latest, version) > 0

      versions.each_key do |candidate|
        if parse_semver(candidate).nil?
          Core.die("npm registry versions contains unsupported version #{candidate.inspect}")
        end
        next unless compare_semver(candidate, version) > 0

        newer_versions << candidate
      end

      unless newer_versions.empty?
        Core.die(
          "refusing stale npm write for #{package_name}@#{version}: newer version already exists on registry " \
          "(#{newer_versions.uniq.join(', ')}). Publishing #{version} would move latest backwards; publish only the newest release or cut a new release"
        )
      end

      latest_status = latest.nil? ? :absent : :older
      {
        state: :absent,
        latest: latest,
        latest_status: latest_status,
        next_action: :publish_latest,
        next_action_summary: "Safe to publish #{package_name}@#{version} as latest (dry-run performs no write)."
      }
    end

    def verify_ci_provenance!(entry, version:, integrity:, expected_sha512_hex:, repository:, package_name:, registry_uri:, fetcher:)
      attestations = entry.dig("dist", "attestations")
      unless attestations.is_a?(Hash)
        fail_provenance!(package_name, version, integrity, "dist.attestations is missing")
      end

      predicate_type = attestations.dig("provenance", "predicateType")
      unless predicate_type == SLSA_PROVENANCE_V1
        fail_provenance!(package_name, version, integrity, "expected provenance predicateType #{SLSA_PROVENANCE_V1}, got #{predicate_type.inspect}")
      end

      url = attestations["url"].to_s.strip
      fail_provenance!(package_name, version, integrity, "dist.attestations.url is missing") if url.empty?

      att_uri = begin
        URI.parse(url)
      rescue URI::InvalidURIError => error
        fail_provenance!(package_name, version, integrity, "invalid attestation URL #{url.inspect}: #{error.message}")
      end

      unless [att_uri.scheme, att_uri.host, att_uri.port] == [registry_uri.scheme, registry_uri.host, registry_uri.port]
        fail_provenance!(package_name, version, integrity, "attestation URL #{url} does not match registry origin #{registry_uri.scheme}://#{registry_uri.host}")
      end

      response = fetcher.call(att_uri)
      unless response.fetch(:status).to_i == 200
        fail_provenance!(package_name, version, integrity, "attestation endpoint returned HTTP #{response.fetch(:status)}")
      end

      payload = parse_json_hash!(response.fetch(:body), "npm attestations for #{package_name}@#{version}")
      list = payload["attestations"]
      fail_provenance!(package_name, version, integrity, "attestations array is missing") unless list.is_a?(Array)

      prov = list.find { |item| item.is_a?(Hash) && item["predicateType"] == SLSA_PROVENANCE_V1 }
      fail_provenance!(package_name, version, integrity, "no #{SLSA_PROVENANCE_V1} attestation entry found") if prov.nil?

      bundle = prov["bundle"]
      fail_provenance!(package_name, version, integrity, "attestation bundle is missing") unless bundle.is_a?(Hash)

      verification_material = bundle["verificationMaterial"]
      unless verification_material.is_a?(Hash) && !verification_material.empty?
        fail_provenance!(package_name, version, integrity, "bundle verificationMaterial is missing")
      end

      envelope = bundle["dsseEnvelope"]
      unless envelope.is_a?(Hash) && envelope["payloadType"] == IN_TOTO_PAYLOAD_TYPE && !envelope["payload"].to_s.empty?
        fail_provenance!(package_name, version, integrity, "dsseEnvelope is missing or has unexpected payloadType")
      end

      signatures = envelope["signatures"]
      valid_signatures = signatures.is_a?(Array) && !signatures.empty? &&
        signatures.all? { |entry| entry.is_a?(Hash) && entry["sig"].is_a?(String) && !entry["sig"].strip.empty? }
      unless valid_signatures
        fail_provenance!(package_name, version, integrity, "dsseEnvelope signatures are missing or empty")
      end

      statement = decode_in_toto_statement!(envelope["payload"], package_name, version, integrity)
      unless statement["_type"].to_s.start_with?("https://in-toto.io/Statement/") && statement["predicateType"] == SLSA_PROVENANCE_V1
        fail_provenance!(package_name, version, integrity, "unexpected in-toto statement type or predicateType")
      end

      expected_subject = "pkg:npm/#{package_name}@#{version}"
      subjects = Array(statement["subject"])
      matched_subject = subjects.find do |subject|
        subject.is_a?(Hash) &&
          subject["name"] == expected_subject &&
          subject.dig("digest", "sha512").to_s.downcase == expected_sha512_hex
      end
      fail_provenance!(package_name, version, integrity, "provenance subject does not match #{expected_subject} sha512") if matched_subject.nil?

      workflow = statement.dig("predicate", "buildDefinition", "externalParameters", "workflow")
      fail_provenance!(package_name, version, integrity, "provenance workflow parameters are missing") unless workflow.is_a?(Hash)

      expected_repo_url = "https://github.com/#{repository}"
      unless workflow["repository"] == expected_repo_url
        fail_provenance!(package_name, version, integrity, "provenance repository #{workflow['repository'].inspect} does not match #{expected_repo_url}")
      end

      unless workflow["path"] == PUBLISH_WORKFLOW_PATH
        fail_provenance!(package_name, version, integrity, "provenance workflow path #{workflow['path'].inspect} does not match #{PUBLISH_WORKFLOW_PATH}")
      end

      allowed_refs = ["refs/tags/v#{version}", "refs/heads/main"]
      unless allowed_refs.include?(workflow["ref"])
        fail_provenance!(package_name, version, integrity, "provenance workflow ref #{workflow['ref'].inspect} is not in #{allowed_refs.join(', ')}")
      end

      builder_id = statement.dig("predicate", "runDetails", "builder", "id").to_s
      unless builder_id == GITHUB_HOSTED_BUILDER_ID
        fail_provenance!(package_name, version, integrity, "provenance builder #{builder_id.inspect} is not #{GITHUB_HOSTED_BUILDER_ID}")
      end

      { workflow_ref: workflow["ref"], builder_id: builder_id }
    end

    def decode_in_toto_statement!(encoded, package_name, version, integrity)
      decoded = Base64.strict_decode64(encoded.to_s)
      parsed = JSON.parse(decoded)
      return parsed if parsed.is_a?(Hash)

      fail_provenance!(package_name, version, integrity, "decoded in-toto statement is not a JSON object")
    rescue ArgumentError, JSON::ParserError => error
      fail_provenance!(package_name, version, integrity, "failed to decode in-toto statement: #{error.message}")
    end

    def fail_provenance!(package_name, version, integrity, reason)
      Core.die(
        "npm package #{package_name}@#{version} matches integrity #{integrity}, but CI provenance check failed (#{reason}). " \
        "Never overwrite or unpublish; inspect the published package and cut a new patch release if it was not published by trusted CI"
      )
    end

    def parse_json_hash!(body, label)
      parsed = JSON.parse(body.to_s)
      Core.die("#{label} returned unexpected JSON") unless parsed.is_a?(Hash)

      parsed
    rescue JSON::ParserError => error
      Core.die("failed to parse #{label}: #{error.message}")
    end

    def resolve_workflow_commit!(workflow_commit, workflow_root: NpmPackage::ROOT)
      candidate = workflow_commit.to_s.strip
      candidate = Shell.capture!("git", "-C", workflow_root, "rev-parse", "HEAD").strip if candidate.empty?
      unless candidate.match?(ReleaseMetadata::FULL_COMMIT_SHA)
        Core.die("workflow commit must be a full 40-character commit SHA, got #{candidate.inspect}")
      end
      candidate
    end

    def dry_run!(version:, repo_root:, repository: "runewarp/runewarp", workflow_commit: nil, expected_commit: nil,
                 registry_url: DEFAULT_REGISTRY, step_summary_path: nil, http_fetcher: nil,
                 rebuilder: nil, stdout: $stdout, stderr: $stderr)
      tag = require_supported_version!(version)
      resolved_workflow_commit = resolve_workflow_commit!(workflow_commit)
      rebuilt = nil

      Core.with_temp_dir("npm-recovery-dry-run") do |target_dir|
        build_fn = rebuilder || NpmPackage.method(:rebuild!)
        rebuilt = build_fn.call(
          version: version,
          out: target_dir,
          repo_root: repo_root,
          repository: repository,
          expected_commit: expected_commit,
          emit_json: false
        )
      end

      release_commit = rebuilt.fetch(:commit)
      registry = inspect_registry!(
        version: version,
        integrity: rebuilt.fetch(:integrity),
        repository: repository,
        registry_url: registry_url,
        http_fetcher: http_fetcher
      )

      result = {
        mode: "dry-run",
        package: PACKAGE_NAME,
        version: version,
        tag: tag,
        repository: repository,
        workflow_commit: resolved_workflow_commit,
        release_commit: release_commit,
        workflow_matches_release: resolved_workflow_commit == release_commit,
        filename: rebuilt.fetch(:filename),
        packed: rebuilt.fetch(:packed),
        unpacked: rebuilt.fetch(:unpacked),
        sha256: rebuilt.fetch(:sha256),
        integrity: rebuilt.fetch(:integrity),
        registry_url: registry_url,
        registry_state: registry.fetch(:state),
        latest: registry[:latest],
        latest_status: registry.fetch(:latest_status),
        next_action: registry.fetch(:next_action),
        next_action_summary: registry.fetch(:next_action_summary)
      }
      result[:provenance_ref] = registry[:provenance_ref] if registry[:provenance_ref]

      report_dry_run(result, stderr: stderr)
      write_step_summary(step_summary_path, result)
      stdout.puts(JSON.generate(result))
      result
    rescue Error => error
      write_failure_summary(
        step_summary_path,
        version: version,
        tag: tag,
        workflow_commit: resolved_workflow_commit,
        release_commit: rebuilt && rebuilt[:commit],
        integrity: rebuilt && rebuilt[:integrity],
        error: error
      )
      raise error
    end

    def report_dry_run(result, stderr: $stderr)
      stderr.puts("\n==> npm recovery dry-run for #{result[:package]}@#{result[:version]}")
      stderr.puts("  - Workflow commit: #{result[:workflow_commit]}")
      stderr.puts("  - Verified release commit: #{result[:release_commit]}#{result[:workflow_matches_release] ? '' : ' (differs from workflow commit)'}")
      stderr.puts("  - Rebuilt tarball: #{result[:filename]} (sha256=#{result[:sha256]}, integrity=#{result[:integrity]})")
      stderr.puts("  - Registry state: #{result[:registry_state]} (latest=#{result[:latest] || 'none'}, #{result[:latest_status]})")
      stderr.puts("  - Provenance ref: #{result[:provenance_ref]}") if result[:provenance_ref]
      stderr.puts("  - Next action: #{result[:next_action]} (#{result[:next_action_summary]})")
      stderr.puts("done: npm recovery dry-run passed (no registry write and no OIDC token exchange performed)")
    end

    def write_step_summary(path, result)
      return if path.nil? || path.to_s.strip.empty?

      summary = +"## npm recovery dry-run\n\n"
      summary << "- Package: `#{result[:package]}@#{result[:version]}` (`#{result[:tag]}`)\n"
      summary << "- Workflow commit: `#{result[:workflow_commit]}`\n"
      summary << "- Verified release commit: `#{result[:release_commit]}`\n"
      summary << "- Tarball: `#{result[:filename]}`\n"
      summary << "- SHA-256: `#{result[:sha256]}`\n"
      summary << "- Integrity: `#{result[:integrity]}`\n"
      summary << "- Registry state: `#{result[:registry_state]}` (`latest`: `#{result[:latest] || 'none'}`)\n"
      summary << "- Provenance ref: `#{result[:provenance_ref]}`\n" if result[:provenance_ref]
      summary << "- Next action: `#{result[:next_action]}`: #{result[:next_action_summary]}\n"
      summary << "- Mode: dry-run (No registry write or OIDC exchange performed.)\n"
      File.open(path, "a", encoding: "utf-8") { |handle| handle.write(summary) }
    end

    def write_failure_summary(path, version:, tag:, workflow_commit:, release_commit:, integrity:, error:)
      return if path.nil? || path.to_s.strip.empty?

      summary = +"## npm recovery dry-run (Failed)\n\n"
      summary << "- Package: `#{PACKAGE_NAME}@#{version}` (`#{tag}`)\n" if tag
      summary << "- Workflow commit: `#{workflow_commit}`\n" if workflow_commit
      summary << "- Verified release commit: `#{release_commit}`\n" if release_commit
      summary << "- Rebuilt integrity: `#{integrity}`\n" if integrity
      summary << "- Error: #{error.message}\n"
      File.open(path, "a", encoding: "utf-8") { |handle| handle.write(summary) }
    end
  end
end
