# frozen_string_literal: true

require "digest"
require "fileutils"
require "json"
require "open3"
require_relative "npm_recovery"

module Runewarp
  # Live npm package preparation, isolated OIDC publication, and post-publish registry
  # verification. Keeps package execution out of the privileged publish job, re-verifies
  # attested tarball bytes across job boundaries, rechecks the registry inside the
  # serialized publish step, handles lost replies without blind duplicate publishes, and
  # verifies registry identity, owner, integrity, latest, and provenance before running
  # clean-cache smoke tests.
  module NpmPublish
    PACKAGE_NAME = NpmRecovery::PACKAGE_NAME
    DEFAULT_REGISTRY = NpmRecovery::DEFAULT_REGISTRY
    DEFAULT_EXPECTED_OWNER = "dtcristo"
    EXPECTED_NODE_VERSION = "v26.13.0"
    EXPECTED_NPM_VERSION = "11.20.0"
    LOST_REPLY_ATTEMPTS = 5
    LOST_REPLY_DELAY_SECONDS = 5
    PROPAGATION_ATTEMPTS = 6
    PROPAGATION_DELAY_SECONDS = 10

    NETWORK_PASSTHROUGH_ENV = %w[
      SSL_CERT_FILE
      SSL_CERT_DIR
      HTTPS_PROXY
      HTTP_PROXY
      NO_PROXY
      https_proxy
      http_proxy
      no_proxy
      NODE_EXTRA_CA_CERTS
      TMPDIR
    ].freeze

    OIDC_EXACT_PASSTHROUGH_ENV = %w[
      ACTIONS_ID_TOKEN_REQUEST_URL
      ACTIONS_ID_TOKEN_REQUEST_TOKEN
      CI
    ].freeze

    EXCLUDED_GITHUB_ENV = %w[
      GITHUB_TOKEN
      GITHUB_ENV
      GITHUB_PATH
      GITHUB_OUTPUT
      GITHUB_STEP_SUMMARY
    ].freeze

    module_function

    def prepare!(version:, repo_root:, out:, repository: "runewarp/runewarp", workflow_commit: nil,
                 expected_commit: nil, github_output: nil, step_summary_path: nil, rebuilder: nil,
                 stdout: $stdout, stderr: $stderr)
      tag = NpmRecovery.require_supported_version!(version)
      resolved_workflow_commit = NpmRecovery.resolve_workflow_commit!(workflow_commit)
      Core.die("output directory is required for --prepare") if out.to_s.strip.empty?

      rebuilt = nil
      build_fn = rebuilder || NpmPackage.method(:rebuild!)
      rebuilt = build_fn.call(
        version: version,
        out: out,
        repo_root: repo_root,
        repository: repository,
        expected_commit: expected_commit,
        emit_json: false
      )

      result = {
        mode: "prepare",
        package: PACKAGE_NAME,
        version: version,
        tag: tag,
        repository: repository,
        workflow_commit: resolved_workflow_commit,
        release_commit: rebuilt.fetch(:commit),
        filename: rebuilt.fetch(:filename),
        packed: rebuilt.fetch(:packed),
        unpacked: rebuilt.fetch(:unpacked),
        sha256: rebuilt.fetch(:sha256),
        integrity: rebuilt.fetch(:integrity),
        path: rebuilt.fetch(:path)
      }

      Core.write_github_output(github_output, "filename", result[:filename])
      Core.write_github_output(github_output, "sha256", result[:sha256])
      Core.write_github_output(github_output, "integrity", result[:integrity])
      Core.write_github_output(github_output, "workflow_commit", result[:workflow_commit])

      stderr.puts("\n==> Prepared verified npm package #{result[:package]}@#{result[:version]}")
      stderr.puts("  - Workflow commit: #{result[:workflow_commit]}")
      stderr.puts("  - Verified release commit: #{result[:release_commit]}")
      stderr.puts("  - Tarball: #{result[:filename]} (sha256=#{result[:sha256]}, integrity=#{result[:integrity]})")
      stderr.puts("done: verified npm package prepared for isolated publication")
      write_prepare_summary(step_summary_path, result)
      stdout.puts(JSON.generate(result))
      result
    rescue Error => error
      write_failure_summary(
        step_summary_path,
        heading: "npm package preparation (Failed)",
        version: version,
        tag: tag,
        workflow_commit: resolved_workflow_commit,
        release_commit: rebuilt && rebuilt[:commit],
        integrity: rebuilt && rebuilt[:integrity],
        error: error
      )
      raise error
    end

    def verify_tarball!(version:, tarball_path:, expected_sha256:, expected_integrity:, release_commit:,
                        repository: "runewarp/runewarp", attestation_verifier: nil)
      tag = NpmRecovery.require_supported_version!(version)
      unless release_commit.to_s.match?(ReleaseMetadata::FULL_COMMIT_SHA)
        Core.die("release commit must be a full 40-character commit SHA, got #{release_commit.inspect}")
      end
      unless expected_sha256.to_s.match?(/\A[0-9a-f]{64}\z/)
        Core.die("expected 64-character lowercase hex SHA-256, got #{expected_sha256.inspect}")
      end
      NpmRecovery.sha512_hex_from_integrity!(expected_integrity)

      raw_path = tarball_path.to_s.strip
      Core.die("npm tarball path is required") if raw_path.empty?
      Core.die("npm tarball #{raw_path} is missing") unless File.exist?(raw_path) || File.symlink?(raw_path)

      stat = File.lstat(raw_path)
      Core.die("npm tarball #{raw_path} must be a regular file, not a symlink or directory") unless stat.file?

      expected_filename = "#{PACKAGE_NAME}-#{version}.tgz"
      actual_filename = File.basename(raw_path)
      unless actual_filename == expected_filename
        Core.die("npm tarball filename #{actual_filename.inspect} does not match expected #{expected_filename.inspect}")
      end

      actual_sha256 = Digest::SHA256.file(raw_path).hexdigest
      unless actual_sha256 == expected_sha256
        Core.die("npm tarball SHA-256 mismatch: expected #{expected_sha256}, got #{actual_sha256}")
      end

      actual_integrity = "sha512-#{Digest::SHA512.file(raw_path).base64digest}"
      unless actual_integrity == expected_integrity
        Core.die("npm tarball integrity mismatch: expected #{expected_integrity}, got #{actual_integrity}")
      end

      abs_path = File.expand_path(raw_path)
      verifier = attestation_verifier || ReleaseAssets.method(:verify_attestations!)
      verifier.call(
        { expected_filename => { path: abs_path } },
        repository: repository,
        tag: tag,
        release_commit: release_commit
      )

      {
        tag: tag,
        filename: expected_filename,
        path: abs_path,
        sha256: actual_sha256,
        integrity: actual_integrity
      }
    end

    def publish!(version:, tarball_path:, expected_sha256:, expected_integrity:, release_commit:,
                 workflow_commit: nil, repository: "runewarp/runewarp", registry_url: DEFAULT_REGISTRY,
                 step_summary_path: nil, attestation_verifier: nil, http_fetcher: nil, publisher: nil,
                 lost_reply_attempts: LOST_REPLY_ATTEMPTS, lost_reply_delay_seconds: LOST_REPLY_DELAY_SECONDS,
                 stdout: $stdout, stderr: $stderr)
      Core.validate_retry_options!(lost_reply_attempts, lost_reply_delay_seconds)
      tag = NpmRecovery.require_supported_version!(version)
      resolved_workflow_commit = NpmRecovery.resolve_workflow_commit!(workflow_commit)

      verified = verify_tarball!(
        version: version,
        tarball_path: tarball_path,
        expected_sha256: expected_sha256,
        expected_integrity: expected_integrity,
        release_commit: release_commit,
        repository: repository,
        attestation_verifier: attestation_verifier
      )

      registry = NpmRecovery.inspect_registry!(
        version: version,
        integrity: verified[:integrity],
        repository: repository,
        registry_url: registry_url,
        http_fetcher: http_fetcher
      )

      if registry[:state] == :matching
        result = build_publish_result(
          outcome: :already_published,
          version: version,
          tag: tag,
          repository: repository,
          workflow_commit: resolved_workflow_commit,
          release_commit: release_commit,
          verified: verified,
          registry_url: registry_url,
          latest: registry[:latest],
          latest_status: registry[:latest_status],
          provenance_ref: registry[:provenance_ref]
        )
        report_publish(result, stderr: stderr)
        write_publish_summary(step_summary_path, result)
        stdout.puts(JSON.generate(result))
        return result
      end

      unless registry[:state] == :absent && registry[:next_action] == :publish_latest
        Core.die("unexpected registry state #{registry[:state].inspect} for #{PACKAGE_NAME}@#{version}")
      end

      publish_error = nil
      Core.with_temp_dir("npm-publish") do |scratch|
        env = publish_env(scratch, registry_url: registry_url)
        command = ["npm", "publish", "--provenance", "--access", "public", "--ignore-scripts", verified[:path]]
        run_publish = publisher || ->(command:, env:, chdir:) { Shell.capture!(*command, env: env, chdir: chdir) }
        begin
          run_publish.call(command: command, env: env, chdir: scratch)
        rescue Error => error
          publish_error = error
        end
      end

      if publish_error.nil?
        result = build_publish_result(
          outcome: :published,
          version: version,
          tag: tag,
          repository: repository,
          workflow_commit: resolved_workflow_commit,
          release_commit: release_commit,
          verified: verified,
          registry_url: registry_url,
          latest: version,
          latest_status: :matches
        )
        report_publish(result, stderr: stderr)
        write_publish_summary(step_summary_path, result)
        stdout.puts(JSON.generate(result))
        return result
      end

      recovered = inspect_after_ambiguous_publish!(
        version: version,
        integrity: verified[:integrity],
        repository: repository,
        registry_url: registry_url,
        publish_error: publish_error,
        http_fetcher: http_fetcher,
        attempts: lost_reply_attempts,
        delay_seconds: lost_reply_delay_seconds,
        stderr: stderr
      )

      result = build_publish_result(
        outcome: :recovered_after_ambiguous_publish,
        version: version,
        tag: tag,
        repository: repository,
        workflow_commit: resolved_workflow_commit,
        release_commit: release_commit,
        verified: verified,
        registry_url: registry_url,
        latest: recovered[:latest],
        latest_status: recovered[:latest_status],
        provenance_ref: recovered[:provenance_ref],
        publish_error: publish_error.message
      )
      report_publish(result, stderr: stderr)
      write_publish_summary(step_summary_path, result)
      stdout.puts(JSON.generate(result))
      result
    rescue Error => error
      write_failure_summary(
        step_summary_path,
        heading: "npm publish (Failed)",
        version: version,
        tag: tag,
        workflow_commit: resolved_workflow_commit,
        release_commit: release_commit,
        integrity: expected_integrity,
        error: error
      )
      raise error
    end

    def inspect_after_ambiguous_publish!(version:, integrity:, repository:, registry_url:, publish_error:,
                                         http_fetcher:, attempts:, delay_seconds:, stderr:)
      stderr.puts("warning: npm publish returned an error (#{publish_error.message.delete_prefix('error: ')}); inspecting registry read-only without retrying publish")
      last_transient_error = nil

      attempts.times do |idx|
        attempt = idx + 1
        begin
          state = NpmRecovery.inspect_registry!(
            version: version,
            integrity: integrity,
            repository: repository,
            registry_url: registry_url,
            http_fetcher: http_fetcher
          )
          return state if state[:state] == :matching

          last_transient_error = nil
        rescue Error => error
          raise error unless transient_registry_error?(error)

          last_transient_error = error
        end

        break if attempt == attempts

        stderr.puts("warning: #{PACKAGE_NAME}@#{version} not confirmed on registry yet (attempt #{attempt}/#{attempts}); rechecking in #{delay_seconds}s")
        sleep(delay_seconds) if delay_seconds.positive?
      end

      if last_transient_error
        Core.die(
          "npm publish failed (#{publish_error.message.delete_prefix('error: ')}) and read-only registry recheck failed " \
          "(#{last_transient_error.message.delete_prefix('error: ')}); inspect npmjs.org before dispatching npm-only recovery"
        )
      end

      Core.die(
        "npm publish failed (#{publish_error.message.delete_prefix('error: ')}) and #{PACKAGE_NAME}@#{version} was still absent after " \
        "#{attempts} read-only registry checks; inspect npmjs.org before dispatching npm-only recovery (targets=npm, dry_run=true first)"
      )
    end

    def verify_published!(version:, integrity:, expected_owner: DEFAULT_EXPECTED_OWNER, repository: "runewarp/runewarp",
                          registry_url: DEFAULT_REGISTRY, step_summary_path: nil, http_fetcher: nil, smoke_runner: nil,
                          poll_attempts: PROPAGATION_ATTEMPTS, poll_delay_seconds: PROPAGATION_DELAY_SECONDS,
                          stdout: $stdout, stderr: $stderr)
      Core.validate_retry_options!(poll_attempts, poll_delay_seconds)
      tag = NpmRecovery.require_supported_version!(version)
      expected_sha512_hex = NpmRecovery.sha512_hex_from_integrity!(integrity)
      owner = expected_owner.to_s.strip
      Core.die("expected npm owner is required") if owner.empty?

      verified_registry = wait_for_verified_registry!(
        version: version,
        integrity: integrity,
        expected_sha512_hex: expected_sha512_hex,
        expected_owner: owner,
        repository: repository,
        registry_url: registry_url,
        http_fetcher: http_fetcher,
        poll_attempts: poll_attempts,
        poll_delay_seconds: poll_delay_seconds,
        stderr: stderr
      )

      smoke = smoke_runner || method(:run_clean_cache_smoke!)
      smoke.call(spec: "#{PACKAGE_NAME}@#{version}", version: version, registry_url: registry_url, full_cli_checks: true)
      exact_smoke = "passed"

      bare_smoke = if verified_registry[:latest_status] == :matches
        smoke.call(spec: PACKAGE_NAME, version: version, registry_url: registry_url, full_cli_checks: false)
        "passed"
      else
        stderr.puts("skipped: bare-command smoke skipped because dist-tags.latest is already on newer version #{verified_registry[:latest]}")
        "skipped (latest=#{verified_registry[:latest]})"
      end

      result = {
        mode: "verify-published",
        package: PACKAGE_NAME,
        version: version,
        tag: tag,
        repository: repository,
        registry_url: registry_url,
        expected_owner: owner,
        integrity: integrity,
        latest: verified_registry[:latest],
        latest_status: verified_registry[:latest_status],
        provenance_ref: verified_registry[:provenance_ref],
        exact_smoke: exact_smoke,
        bare_smoke: bare_smoke
      }

      stderr.puts("\n==> Verified published npm package #{PACKAGE_NAME}@#{version}")
      stderr.puts("  - Owner: #{owner}")
      stderr.puts("  - Integrity: #{integrity}")
      stderr.puts("  - dist-tags.latest: #{result[:latest]} (#{result[:latest_status]})")
      stderr.puts("  - Provenance ref: #{result[:provenance_ref]}")
      stderr.puts("  - Exact-version smoke (#{PACKAGE_NAME}@#{version}): #{exact_smoke}")
      stderr.puts("  - Bare-command smoke (#{PACKAGE_NAME}): #{bare_smoke}")
      stderr.puts("done: published npm package verified")
      write_verify_summary(step_summary_path, result)
      stdout.puts(JSON.generate(result))
      result
    rescue Error => error
      write_failure_summary(
        step_summary_path,
        heading: "npm post-publish verification (Failed)",
        version: version,
        tag: tag,
        integrity: integrity,
        error: error
      )
      raise error
    end

    def wait_for_verified_registry!(version:, integrity:, expected_sha512_hex:, expected_owner:, repository:,
                                    registry_url:, http_fetcher:, poll_attempts:, poll_delay_seconds:, stderr:)
      uri = NpmRecovery.packument_uri(registry_url, PACKAGE_NAME)
      fetcher = http_fetcher || NpmRecovery.default_http_fetcher
      last_reason = nil

      poll_attempts.times do |idx|
        attempt = idx + 1
        begin
          response = fetcher.call(uri)
          status = response.fetch(:status).to_i
          if status == 404 || status == 429 || status >= 500
            last_reason = "npm registry returned HTTP #{status} for #{uri}"
          elsif status != 200
            Core.die("npm registry returned HTTP #{status} for #{uri}")
          else
            payload = NpmRecovery.parse_json_hash!(response.fetch(:body), "npm registry metadata for #{PACKAGE_NAME}")
            unless payload["name"] == PACKAGE_NAME
              Core.die("npm registry returned package #{payload['name'].inspect}, expected #{PACKAGE_NAME.inspect}")
            end

            dist_tags = payload["dist-tags"]
            Core.die("npm registry metadata for #{PACKAGE_NAME} is missing a dist-tags object") unless dist_tags.is_a?(Hash)
            versions = payload["versions"]
            Core.die("npm registry metadata for #{PACKAGE_NAME} is missing a versions object") unless versions.is_a?(Hash)

            if versions.key?(version)
              return verify_published_packument_entry!(
                payload: payload,
                entry: versions[version],
                version: version,
                integrity: integrity,
                expected_sha512_hex: expected_sha512_hex,
                expected_owner: expected_owner,
                repository: repository,
                registry_uri: uri,
                fetcher: fetcher
              )
            end

            last_reason = "#{PACKAGE_NAME}@#{version} not yet present in registry versions"
          end
        rescue Error => error
          raise error unless transient_registry_error?(error)

          last_reason = error.message.delete_prefix("error: ")
        end

        break if attempt == poll_attempts

        stderr.puts("warning: waiting for #{PACKAGE_NAME}@#{version} on registry (attempt #{attempt}/#{poll_attempts}: #{last_reason}); retrying in #{poll_delay_seconds}s")
        sleep(poll_delay_seconds) if poll_delay_seconds.positive?
      end

      Core.die("published npm package #{PACKAGE_NAME}@#{version} did not verify after #{poll_attempts} attempts: #{last_reason}")
    end

    def verify_published_packument_entry!(payload:, entry:, version:, integrity:, expected_sha512_hex:,
                                          expected_owner:, repository:, registry_uri:, fetcher:)
      Core.die("npm registry entry for #{PACKAGE_NAME}@#{version} is malformed") unless entry.is_a?(Hash)
      unless entry["name"] == PACKAGE_NAME
        Core.die("npm package identity mismatch for #{PACKAGE_NAME}@#{version}: got #{entry['name'].inspect}")
      end
      unless entry["version"] == version
        Core.die("npm package version mismatch for #{PACKAGE_NAME}@#{version}: got #{entry['version'].inspect}")
      end

      maintainers = payload["maintainers"]
      owner_names = maintainers.is_a?(Array) ? maintainers.filter_map { |m| m["name"] if m.is_a?(Hash) && m["name"].is_a?(String) } : []
      unless owner_names.include?(expected_owner)
        Core.die("npm package #{PACKAGE_NAME} maintainers #{owner_names.inspect} do not include expected owner #{expected_owner.inspect}")
      end

      NpmRecovery.inspect_existing_version!(
        entry,
        version: version,
        integrity: integrity,
        expected_sha512_hex: expected_sha512_hex,
        latest: payload.dig("dist-tags", "latest"),
        repository: repository,
        package_name: PACKAGE_NAME,
        registry_uri: registry_uri,
        fetcher: fetcher
      )
    end

    def run_clean_cache_smoke!(spec:, version:, registry_url: DEFAULT_REGISTRY, full_cli_checks: true, extra_env: {})
      Core.die("npm smoke requires an unprivileged user") if Process.euid.zero?

      Core.section("Clean-cache smoke test for #{spec}")
      Core.with_temp_dir("npm-published-smoke") do |scratch|
        env = verify_smoke_env(scratch, registry_url: registry_url).merge(extra_env)
        install = File.join(scratch, "install")
        Dir.mkdir(install)
        File.write(File.join(install, "package.json"), "{}\n")

        Shell.capture!("npm", "install", "--ignore-scripts", "--prefer-online", "--no-audit", "--no-fund", spec, env: env, chdir: install)
        Shell.capture!("npm", "audit", "signatures", env: env, chdir: install)

        launcher = File.join(install, "node_modules/.bin/runewarp")
        Core.die("missing installed launcher for #{spec}") unless File.symlink?(launcher) && File.executable?(launcher)

        expected = "runewarp #{version}"
        actual = Shell.capture!(launcher, "--version", env: env, chdir: install).chomp
        Core.die("#{spec} launcher: expected #{expected.inspect}, got #{actual.inspect}") unless actual == expected

        if full_cli_checks
          Core.die("#{spec}: missing npm help") unless Shell.capture!(launcher, "--help", env: env, chdir: install).include?("Usage: runewarp ")
          Core.die("#{spec}: missing npm run help") unless Shell.capture!(launcher, "run", "--help", env: env, chdir: install).include?("Usage: runewarp run ")

          invalid = "no such * command"
          _, err, status = Open3.capture3(env, launcher, invalid, chdir: install)
          unless status.exitstatus == 2 && err.include?(invalid)
            Core.die("#{spec}: lost argument or exit status (exit=#{status.exitstatus}): #{err}")
          end
        end

        npx_actual = Shell.capture!("npx", "--yes=false", "--", "runewarp", "--version", env: env, chdir: install).chomp
        Core.die("#{spec} npx: expected #{expected.inspect}, got #{npx_actual.inspect}") unless npx_actual == expected

        Core.success("Clean-cache smoke passed for #{spec}")
      end
    end

    def publish_env(scratch, registry_url:)
      build_isolated_npm_env(scratch, registry_url: registry_url, include_oidc: true, prefer_online: false)
    end

    def verify_smoke_env(scratch, registry_url:)
      build_isolated_npm_env(scratch, registry_url: registry_url, include_oidc: false, prefer_online: true)
    end

    def build_isolated_npm_env(scratch, registry_url:, include_oidc:, prefer_online:)
      node_dir = resolve_node_bin_dir!
      empty_user_rc = File.join(scratch, "empty-user.npmrc")
      empty_global_rc = File.join(scratch, "empty-global.npmrc")
      File.write(empty_user_rc, "")
      File.write(empty_global_rc, "")

      env = ENV.keys.to_h { |key| [key, nil] }
      NETWORK_PASSTHROUGH_ENV.each { |key| env[key] = ENV[key] if ENV.key?(key) }
      if include_oidc
        OIDC_EXACT_PASSTHROUGH_ENV.each { |key| env[key] = ENV[key] if ENV.key?(key) }
        ENV.each do |key, value|
          next unless (key.start_with?("GITHUB_") && !EXCLUDED_GITHUB_ENV.include?(key)) || key.start_with?("RUNNER_")

          env[key] = value
        end
      end

      env.merge!(
        "HOME" => scratch,
        "PATH" => "#{node_dir}:/usr/bin:/bin",
        "npm_config_cache" => File.join(scratch, "npm-cache"),
        "npm_config_userconfig" => empty_user_rc,
        "npm_config_globalconfig" => empty_global_rc,
        "npm_config_ignore_scripts" => "true",
        "npm_config_audit" => "false",
        "npm_config_fund" => "false",
        "npm_config_update_notifier" => "false",
        "npm_config_registry" => registry_url
      )
      if prefer_online
        env["npm_config_prefer_online"] = "true"
        env["npm_config_prefix"] = File.join(scratch, "empty-prefix")
      end

      { "node" => EXPECTED_NODE_VERSION, "npm" => EXPECTED_NPM_VERSION }.each do |command, expected|
        actual = Shell.capture!(command, "--version", env: env, chdir: scratch).strip
        Core.die("expected #{command} #{expected}, found #{actual}") unless actual == expected
      end
      env
    end

    def resolve_node_bin_dir!
      from_path = ENV.fetch("PATH", "").split(File::PATH_SEPARATOR).find do |entry|
        !entry.empty? && File.executable?(File.join(entry, "node"))
      end
      return from_path if from_path

      File.dirname(Shell.capture!("node", "-p", "process.execPath").strip)
    end

    def transient_registry_error?(error)
      msg = error.message
      msg.include?("failed to query npm registry") ||
        msg.match?(/(?:npm registry|attestation endpoint) returned HTTP (429|5\d\d)\b/)
    end

    def build_publish_result(outcome:, version:, tag:, repository:, workflow_commit:, release_commit:, verified:,
                             registry_url:, latest:, latest_status:, provenance_ref: nil, publish_error: nil)
      result = {
        mode: "publish",
        outcome: outcome,
        package: PACKAGE_NAME,
        version: version,
        tag: tag,
        repository: repository,
        workflow_commit: workflow_commit,
        release_commit: release_commit,
        workflow_matches_release: workflow_commit == release_commit,
        filename: verified[:filename],
        sha256: verified[:sha256],
        integrity: verified[:integrity],
        registry_url: registry_url,
        latest: latest,
        latest_status: latest_status
      }
      result[:provenance_ref] = provenance_ref if provenance_ref
      result[:publish_error] = publish_error if publish_error
      result
    end

    def report_publish(result, stderr:)
      stderr.puts("\n==> npm publish for #{result[:package]}@#{result[:version]} (#{result[:outcome]})")
      stderr.puts("  - Workflow commit: #{result[:workflow_commit]}")
      stderr.puts("  - Verified release commit: #{result[:release_commit]}#{result[:workflow_matches_release] ? '' : ' (differs from workflow commit)'}")
      stderr.puts("  - Verified tarball: #{result[:filename]} (sha256=#{result[:sha256]}, integrity=#{result[:integrity]})")
      stderr.puts("  - dist-tags.latest: #{result[:latest]} (#{result[:latest_status]})")
      stderr.puts("  - Provenance ref: #{result[:provenance_ref]}") if result[:provenance_ref]
      stderr.puts("done: npm publish finished with outcome #{result[:outcome]}")
    end

    def write_prepare_summary(path, result)
      return if path.nil? || path.to_s.strip.empty?

      summary = +"## npm package preparation\n\n"
      summary << "- Package: `#{result[:package]}@#{result[:version]}` (`#{result[:tag]}`)\n"
      summary << "- Workflow commit: `#{result[:workflow_commit]}`\n"
      summary << "- Verified release commit: `#{result[:release_commit]}`\n"
      summary << "- Tarball: `#{result[:filename]}`\n"
      summary << "- SHA-256: `#{result[:sha256]}`\n"
      summary << "- Integrity: `#{result[:integrity]}`\n"
      File.open(path, "a", encoding: "utf-8") { |handle| handle.write(summary) }
    end

    def write_publish_summary(path, result)
      return if path.nil? || path.to_s.strip.empty?

      summary = +"## npm publish\n\n"
      summary << "- Outcome: `#{result[:outcome]}`\n"
      summary << "- Package: `#{result[:package]}@#{result[:version]}` (`#{result[:tag]}`)\n"
      summary << "- Workflow commit: `#{result[:workflow_commit]}`\n"
      summary << "- Verified release commit: `#{result[:release_commit]}`\n"
      summary << "- Tarball: `#{result[:filename]}`\n"
      summary << "- SHA-256: `#{result[:sha256]}`\n"
      summary << "- Integrity: `#{result[:integrity]}`\n"
      summary << "- Registry `latest`: `#{result[:latest]}` (`#{result[:latest_status]}`)\n"
      summary << "- Provenance ref: `#{result[:provenance_ref]}`\n" if result[:provenance_ref]
      File.open(path, "a", encoding: "utf-8") { |handle| handle.write(summary) }
    end

    def write_verify_summary(path, result)
      return if path.nil? || path.to_s.strip.empty?

      summary = +"## npm post-publish verification\n\n"
      summary << "- Package: `#{result[:package]}@#{result[:version]}` (`#{result[:tag]}`)\n"
      summary << "- Owner: `#{result[:expected_owner]}`\n"
      summary << "- Integrity: `#{result[:integrity]}`\n"
      summary << "- Registry `latest`: `#{result[:latest]}` (`#{result[:latest_status]}`)\n"
      summary << "- Provenance ref: `#{result[:provenance_ref]}`\n"
      summary << "- Exact-version smoke (`#{result[:package]}@#{result[:version]}`): #{result[:exact_smoke]}\n"
      summary << "- Bare-command smoke (`#{result[:package]}`): #{result[:bare_smoke]}\n"
      File.open(path, "a", encoding: "utf-8") { |handle| handle.write(summary) }
    end

    def write_failure_summary(path, heading:, version:, tag:, error:, workflow_commit: nil, release_commit: nil, integrity: nil)
      return if path.nil? || path.to_s.strip.empty?

      summary = +"## #{heading}\n\n"
      summary << "- Package: `#{PACKAGE_NAME}@#{version}` (`#{tag}`)\n" if tag
      summary << "- Workflow commit: `#{workflow_commit}`\n" if workflow_commit
      summary << "- Verified release commit: `#{release_commit}`\n" if release_commit
      summary << "- Expected integrity: `#{integrity}`\n" if integrity
      summary << "- Error: #{error.message}\n"
      File.open(path, "a", encoding: "utf-8") { |handle| handle.write(summary) }
    end
  end
end
