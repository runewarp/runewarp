# frozen_string_literal: true

require "base64"
require "digest"
require "erb"
require "fileutils"
require "json"
require "net/http"
require "open3"
require "shellwords"
require "uri"

module Runewarp
  # Renders AUR PKGBUILDs from packaging/aur/<pkg>/PKGBUILD.erb, preflights AUR
  # ownership through the AUR RPC info endpoint, and publishes updates over SSH.
  module Aur
    PACKAGES = %w[runewarp-bin runewarp].freeze
    STATIC_PACKAGES = %w[runewarp-git].freeze
    PUBLISHABLE_PACKAGES = (PACKAGES + STATIC_PACKAGES).freeze
    TEMPLATES = {
      "runewarp-bin" => "packaging/aur/runewarp-bin/PKGBUILD.erb",
      "runewarp" => "packaging/aur/runewarp/PKGBUILD.erb"
    }.freeze
    HOMEPAGE = "https://runewarp.com"
    GIT_URL = "https://github.com/runewarp/runewarp.git"
    COMMIT_AUTHOR_NAME = "Runewarp Maintainers"
    COMMIT_AUTHOR_EMAIL = "maintainers@runewarp.com"
    MAINTAINER = "#{COMMIT_AUTHOR_NAME} <#{COMMIT_AUTHOR_EMAIL}>"
    DEFAULT_AUR_ACCOUNT = "dtcristo"
    AUR_HOST = "aur.archlinux.org"
    AUR_RPC_URL = "https://aur.archlinux.org/rpc/v5/info"
    AUR_SSH_HOST_KEY_TYPE = "ssh-ed25519"
    AUR_SSH_HOST_KEY_BASE64 = "AAAAC3NzaC1lZDI1NTE5AAAAIEuBKrPzbawxA/k2g6NcyV5jmqwJ2s+zpgZGZ7tpLIcN"
    AUR_SSH_HOST_KEY = "#{AUR_HOST} #{AUR_SSH_HOST_KEY_TYPE} #{AUR_SSH_HOST_KEY_BASE64}"
    AUR_SSH_HOST_KEY_FINGERPRINT = "SHA256:RFzBCUItH9LZS0cKB5UE6ceAYhBD5C8GeOBip8Z11+4"
    LINUX_TARGETS = %w[x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu].freeze

    module_function

    def default_template(package)
      rel = TEMPLATES.fetch(package) { Core.die("unsupported AUR package #{package.inspect} (expected: #{PACKAGES.join(', ')})") }
      File.expand_path("../../../#{rel}", __dir__)
    end

    def aur_pkgver(version)
      version_str = version.to_s.strip
      Core.die("version is required") if version_str.empty?

      sanitized = version_str.gsub("-", "")
      unless sanitized.match?(/\A[0-9A-Za-z._+]+\z/)
        Core.die("invalid AUR pkgver derived from version #{version_str.inspect}")
      end

      sanitized
    end

    def validate_pkgrel!(pkgrel)
      rel_str = pkgrel.to_s.strip
      Core.die("pkgrel must be a positive integer, got #{pkgrel.inspect}") unless rel_str.match?(/\A[1-9]\d*\z/)

      rel_str.to_i
    end

    def validate_contributor!(contributor)
      name = contributor.to_s.strip
      Core.die("AUR contributor/account is required") if name.empty?
      unless name.match?(/\A[A-Za-z0-9._-]+\z/)
        Core.die("invalid AUR account #{name.inspect}")
      end

      name
    end

    def host_key_fingerprint(key_line = AUR_SSH_HOST_KEY)
      parts = key_line.to_s.strip.split(/\s+/)
      Core.die("invalid SSH host key entry") unless parts.length >= 3 && parts[1] == AUR_SSH_HOST_KEY_TYPE

      raw = Base64.strict_decode64(parts[2])
      digest = Base64.strict_encode64(Digest::SHA256.digest(raw)).sub(/=+\z/, "")
      "SHA256:#{digest}"
    rescue ArgumentError => error
      Core.die("invalid base64 in SSH host key: #{error.message}")
    end

    def verify_host_key!(key_line = AUR_SSH_HOST_KEY)
      actual = host_key_fingerprint(key_line)
      return actual if actual == AUR_SSH_HOST_KEY_FINGERPRINT

      Core.die("pinned AUR SSH host key fingerprint #{actual} does not match expected #{AUR_SSH_HOST_KEY_FINGERPRINT}")
    end

    def render(
      package:,
      version:,
      pkgrel: 1,
      contributor: DEFAULT_AUR_ACCOUNT,
      manifest_path: nil,
      url_base: nil,
      commit: nil,
      git_url: GIT_URL,
      repo_root: File.expand_path("../../..", __dir__),
      template_path: nil
    )
      pkg = package.to_s.strip
      Core.die("unsupported AUR package #{pkg.inspect} (expected: #{PACKAGES.join(', ')})") unless PACKAGES.include?(pkg)

      version = version.to_s.strip
      pkgver = aur_pkgver(version)
      pkgrel = validate_pkgrel!(pkgrel)
      contributor = validate_contributor!(contributor)
      maintainer = MAINTAINER
      pkgdesc = Homebrew.normalize_description(ReleaseArchives.cargo_description(repo_root))
      Core.die("pkgdesc cannot contain single quotes: #{pkgdesc.inspect}") if pkgdesc.include?("'")
      homepage = HOMEPAGE
      # repo_root is the release source: an older release keeps its unit-less, Apache-only recipe.
      contract = ReleaseContract.for_source(repo_root)
      license = contract.license
      license_files = contract.license_files.keys
      systemd_units = contract.systemd_units.keys

      if pkg == "runewarp-bin"
        base = url_base.to_s.strip.sub(%r{/+\z}, "")
        Core.die("url_base is required for runewarp-bin") if base.empty?
        checksums = parse_linux_manifest(manifest_path, version)
        linux_x64_archive = ReleaseArchives.archive_name(version, "x86_64-unknown-linux-gnu")
        linux_arm_archive = ReleaseArchives.archive_name(version, "aarch64-unknown-linux-gnu")
        linux_x64_url = "#{base}/#{linux_x64_archive}"
        linux_arm_url = "#{base}/#{linux_arm_archive}"
        linux_x64_sha256 = checksums.fetch(linux_x64_archive)
        linux_arm_sha256 = checksums.fetch(linux_arm_archive)
      else
        commit = commit.to_s.strip
        Core.die("commit must be a full 40-character commit SHA, got #{commit.inspect}") unless commit.match?(/\A[0-9a-f]{40}\z/)
        git_url = git_url.to_s.strip
        Core.die("git_url is required for runewarp") if git_url.empty?
      end

      tpl_path = template_path || default_template(pkg)
      template = File.read(tpl_path, encoding: "utf-8")
      ERB.new(template, trim_mode: "-").result(binding)
    end

    def parse_linux_manifest(manifest_path, version)
      Homebrew.parse_manifest(manifest_path, version, targets: LINUX_TARGETS)
    end

    def preflight_ownership!(package:, aur_account: DEFAULT_AUR_ACCOUNT, allow_create: false, skip_if_absent: false, rpc_url: AUR_RPC_URL, rpc_fetcher: nil)
      pkg = package.to_s.strip
      Core.die("unsupported AUR package #{pkg.inspect} (expected: #{PUBLISHABLE_PACKAGES.join(', ')})") unless PUBLISHABLE_PACKAGES.include?(pkg)
      Core.die("--allow-create and --skip-if-absent cannot be combined") if allow_create && skip_if_absent
      if skip_if_absent && !STATIC_PACKAGES.include?(pkg)
        Core.die("--skip-if-absent is only supported for static AUR packages (#{STATIC_PACKAGES.join(', ')})")
      end
      account = validate_contributor!(aur_account)

      query = "arg%5B%5D=#{URI.encode_www_form_component(pkg)}"
      separator = rpc_url.include?("?") ? "&" : "?"
      uri = URI.parse("#{rpc_url}#{separator}#{query}")

      body = rpc_fetcher ? rpc_fetcher.call(uri) : fetch_http_body!(uri)
      payload = JSON.parse(body)
      Core.die("AUR RPC returned unexpected payload") unless payload.is_a?(Hash)
      if payload["type"] == "error"
        Core.die("AUR RPC error for #{pkg}: #{payload['error'] || 'unknown error'}")
      end
      unless payload["type"] == "multiinfo" && payload["results"].is_a?(Array)
        Core.die("AUR RPC returned unexpected response type #{payload['type'].inspect}")
      end

      entry = payload["results"].find { |item| item.is_a?(Hash) && item["Name"] == pkg }
      if entry.nil?
        if allow_create || skip_if_absent
          return { status: :absent, maintainer: nil, version: nil }
        end

        Core.die("AUR package #{pkg} does not exist (pass --allow-create for initial go-live)")
      end

      maintainer = entry["Maintainer"]
      unless maintainer == account
        Core.die("AUR package #{pkg} is maintained by #{maintainer.inspect}, expected #{account.inspect}")
      end

      { status: :owned, maintainer: maintainer, version: entry["Version"] }
    rescue JSON::ParserError => error
      Core.die("failed to parse AUR RPC response: #{error.message}")
    end

    def fetch_http_body!(uri)
      http = Net::HTTP.new(uri.host, uri.port)
      http.use_ssl = (uri.scheme == "https")
      http.open_timeout = 15
      http.read_timeout = 30
      request = Net::HTTP::Get.new(uri.request_uri)
      request["User-Agent"] = "runewarp-release-automation"
      response = http.request(request)
      unless response.is_a?(Net::HTTPSuccess)
        Core.die("AUR RPC request failed with HTTP #{response.code} for #{uri}")
      end

      response.body
    rescue StandardError => error
      raise error if error.is_a?(Runewarp::Error)

      Core.die("AUR RPC request failed for #{uri}: #{error.message}")
    end

    def extract_pkgbuild_version(content)
      pkgver_matches = content.scan(/^\s*pkgver=([^\s#]+)/).flatten
      pkgrel_matches = content.scan(/^\s*pkgrel=([^\s#]+)/).flatten
      epoch_matches = content.scan(/^\s*epoch=([^\s#]+)/).flatten
      Core.die("could not determine existing pkgver from PKGBUILD") unless pkgver_matches.length == 1
      Core.die("could not determine existing pkgrel from PKGBUILD") unless pkgrel_matches.length == 1
      Core.die("ambiguous epoch in PKGBUILD") if epoch_matches.length > 1

      pkgver = pkgver_matches.first.gsub(/\A['"]|['"]\z/, "")
      pkgrel = validate_pkgrel!(pkgrel_matches.first.gsub(/\A['"]|['"]\z/, ""))
      epoch = if epoch_matches.empty?
        0
      else
        epoch_str = epoch_matches.first.gsub(/\A['"]|['"]\z/, "")
        Core.die("invalid epoch in PKGBUILD: #{epoch_str.inspect}") unless epoch_str.match?(/\A\d+\z/)
        epoch_str.to_i
      end
      [pkgver, pkgrel, epoch]
    end

    def extract_srcinfo_version(content)
      pkgver_matches = content.scan(/^\s*pkgver\s*=\s*(\S+)/).flatten
      pkgrel_matches = content.scan(/^\s*pkgrel\s*=\s*(\S+)/).flatten
      epoch_matches = content.scan(/^\s*epoch\s*=\s*(\S+)/).flatten
      Core.die("could not determine existing pkgver from .SRCINFO") unless pkgver_matches.length == 1
      Core.die("could not determine existing pkgrel from .SRCINFO") unless pkgrel_matches.length == 1
      Core.die("ambiguous epoch in .SRCINFO") if epoch_matches.length > 1

      pkgver = pkgver_matches.first
      pkgrel = validate_pkgrel!(pkgrel_matches.first)
      epoch = if epoch_matches.empty?
        0
      else
        epoch_str = epoch_matches.first
        Core.die("invalid epoch in .SRCINFO: #{epoch_str.inspect}") unless epoch_str.match?(/\A\d+\z/)
        epoch_str.to_i
      end
      [pkgver, pkgrel, epoch]
    end

    def extract_existing_version(existing_files)
      pkg_tuple = extract_pkgbuild_version(existing_files.fetch("PKGBUILD"))
      return pkg_tuple unless existing_files.key?(".SRCINFO")

      srcinfo_tuple = extract_srcinfo_version(existing_files.fetch(".SRCINFO"))
      return pkg_tuple if pkg_tuple == srcinfo_tuple

      # Use the higher version so neither PKGBUILD nor .SRCINFO can mask a downgrade.
      pkg_full = pkg_tuple[2] > 0 ? "#{pkg_tuple[2]}:#{pkg_tuple[0]}" : pkg_tuple[0]
      src_full = srcinfo_tuple[2] > 0 ? "#{srcinfo_tuple[2]}:#{srcinfo_tuple[0]}" : srcinfo_tuple[0]
      compare_versions(src_full, pkg_full) > 0 ? srcinfo_tuple : pkg_tuple
    end

    def generate_srcinfo!(pkgbuild_content)
      Core.with_temp_dir("aur-srcinfo") do |dir|
        File.write(File.join(dir, "PKGBUILD"), pkgbuild_content, encoding: "utf-8")
        Shell.capture!("makepkg", "--printsrcinfo", chdir: dir, env: { "AUR_SSH_PRIVATE_KEY" => nil })
      end
    end

    def build_ssh_env(dir, private_key:)
      verify_host_key!(AUR_SSH_HOST_KEY)
      key_text = private_key.to_s
      Core.die("AUR_SSH_PRIVATE_KEY is required for SSH operations") if key_text.strip.empty?
      key_text = "#{key_text}\n" unless key_text.end_with?("\n")

      known_hosts_path = File.join(dir, "known_hosts")
      File.write(known_hosts_path, "#{AUR_SSH_HOST_KEY}\n", encoding: "utf-8")
      File.chmod(0o600, known_hosts_path)

      key_path = File.join(dir, "aur_id_key")
      File.write(key_path, key_text, encoding: "utf-8")
      File.chmod(0o600, key_path)

      ssh_cmd = [
        "ssh",
        "-F", "/dev/null",
        "-i", Shellwords.escape(key_path),
        "-o", "IdentitiesOnly=yes",
        "-o", "StrictHostKeyChecking=yes",
        "-o", "GlobalKnownHostsFile=/dev/null",
        "-o", "UserKnownHostsFile=#{Shellwords.escape(known_hosts_path)}",
        "-o", "HostKeyAlgorithms=#{AUR_SSH_HOST_KEY_TYPE}",
        "-o", "BatchMode=yes"
      ].join(" ")

      { "GIT_SSH_COMMAND" => ssh_cmd }
    end

    def with_git_ssh_env(remote_url, private_key:)
      unless remote_url.start_with?("ssh://")
        return yield({})
      end

      Core.with_temp_dir("aur-ssh") do |ssh_dir|
        yield build_ssh_env(ssh_dir, private_key: private_key)
      end
    end

    def load_static_recipe(package:, repo_root:)
      pkg_dir = File.join(repo_root, "packaging", "aur", package)
      pkgbuild_path = File.join(pkg_dir, "PKGBUILD")
      srcinfo_path = File.join(pkg_dir, ".SRCINFO")
      Core.die("static PKGBUILD not found at #{pkgbuild_path}") unless File.file?(pkgbuild_path)
      Core.die("static .SRCINFO not found at #{srcinfo_path}") unless File.file?(srcinfo_path)

      pkgbuild = File.read(pkgbuild_path, encoding: "utf-8")
      srcinfo = File.read(srcinfo_path, encoding: "utf-8")
      pkg_tuple = extract_pkgbuild_version(pkgbuild)
      srcinfo_tuple = extract_srcinfo_version(srcinfo)
      unless pkg_tuple == srcinfo_tuple
        Core.die("static PKGBUILD and .SRCINFO versions disagree for #{package}")
      end

      {
        pkgbuild: pkgbuild,
        srcinfo: srcinfo,
        pkgver: pkg_tuple[0],
        pkgrel: pkg_tuple[1],
        epoch: pkg_tuple[2]
      }
    end

    def substitute_pkgrel(pkgbuild, pkgrel)
      rel = validate_pkgrel!(pkgrel)
      matches = pkgbuild.scan(/^(\s*pkgrel=)([^\s#]+)/)
      Core.die("could not substitute pkgrel in PKGBUILD") unless matches.length == 1

      pkgbuild.sub(/^(\s*pkgrel=)([^\s#]+)/, "\\1#{rel}")
    end

    def publish!(
      package:,
      version: nil,
      aur_account: DEFAULT_AUR_ACCOUNT,
      manifest_path: nil,
      url_base: nil,
      commit: nil,
      git_url: GIT_URL,
      remote_url: nil,
      ssh_private_key: nil,
      allow_create: false,
      skip_if_absent: false,
      dry_run: false,
      rpc_url: AUR_RPC_URL,
      rpc_fetcher: nil,
      repo_root: File.expand_path("../../..", __dir__),
      template_path: nil
    )
      pkg = package.to_s.strip
      Core.die("unsupported AUR package #{pkg.inspect} (expected: #{PUBLISHABLE_PACKAGES.join(', ')})") unless PUBLISHABLE_PACKAGES.include?(pkg)
      Core.die("--allow-create and --skip-if-absent cannot be combined") if allow_create && skip_if_absent
      is_static = STATIC_PACKAGES.include?(pkg)
      if skip_if_absent && !is_static
        Core.die("--skip-if-absent is only supported for static AUR packages (#{STATIC_PACKAGES.join(', ')})")
      end
      account = validate_contributor!(aur_account)

      static_recipe = nil
      version_str = nil
      if is_static
        static_recipe = load_static_recipe(package: pkg, repo_root: repo_root)
        target_pkgver = static_recipe[:pkgver]
        base_pkgrel = static_recipe[:pkgrel]
        target_epoch = static_recipe[:epoch]
        target_full_ver = target_epoch > 0 ? "#{target_epoch}:#{target_pkgver}" : target_pkgver
      else
        version_str = version.to_s.strip
        target_pkgver = aur_pkgver(version_str)
        base_pkgrel = 1
        target_full_ver = target_pkgver
      end

      Core.section("Publishing AUR package #{pkg}")
      if is_static
        Core.note("Static recipe: #{target_full_ver}-#{base_pkgrel}")
      else
        Core.note("Version: #{version_str} (pkgver=#{target_pkgver})")
      end
      Core.note("AUR account: #{account}")

      preflight = preflight_ownership!(
        package: pkg,
        aur_account: account,
        allow_create: allow_create,
        skip_if_absent: skip_if_absent,
        rpc_url: rpc_url,
        rpc_fetcher: rpc_fetcher
      )
      if preflight[:status] == :absent
        if skip_if_absent
          Core.skipped("AUR package #{pkg} does not exist yet on AUR; skipping until go-live creates it")
          return { status: :skipped_absent, package: pkg }
        end
        Core.note("AUR RPC preflight: package absent (--allow-create enabled)")
      else
        Core.note("AUR RPC preflight: owned by #{preflight[:maintainer]} (current version: #{preflight[:version]})")
      end

      resolved_remote = if !remote_url.to_s.strip.empty?
        remote_url.to_s.strip
      elsif dry_run && ssh_private_key.to_s.strip.empty?
        "https://#{AUR_HOST}/#{pkg}.git"
      else
        "ssh://aur@#{AUR_HOST}/#{pkg}.git"
      end

      Core.with_temp_dir("aur-publish-#{pkg}") do |work_dir|
        repo_dir = File.join(work_dir, pkg)
        if dry_run && preflight[:status] == :absent && resolved_remote.start_with?("https://")
          Shell.capture!("git", "init", "-q", "-b", "master", repo_dir)
        else
          with_git_ssh_env(resolved_remote, private_key: ssh_private_key) do |git_env|
            Shell.capture!("git", "clone", resolved_remote, repo_dir, env: git_env)
          end
        end

        empty_repo = !git_succeeds?(repo_dir, "rev-parse", "--verify", "HEAD")
        if empty_repo && !allow_create
          Core.die("AUR repository #{pkg} is empty (pass --allow-create for initial go-live)")
        end
        existing_tracked = if empty_repo
          []
        else
          Shell.capture!("git", "-C", repo_dir, "ls-files", "-z").split("\0").reject(&:empty?).sort
        end
        unexpected_tracked = existing_tracked - %w[PKGBUILD .SRCINFO]
        unless unexpected_tracked.empty?
          Core.die("refusing to modify AUR repository #{pkg} containing unexpected tracked file(s): #{unexpected_tracked.join(', ')}")
        end

        existing_files = existing_tracked.each_with_object({}) do |rel_path, map|
          full_path = File.join(repo_dir, rel_path)
          map[rel_path] = File.file?(full_path) ? File.read(full_path, encoding: "utf-8") : nil
        end

        render_pair = lambda do |pkgrel|
          if is_static
            if pkgrel == base_pkgrel
              { "PKGBUILD" => static_recipe[:pkgbuild], ".SRCINFO" => static_recipe[:srcinfo] }
            else
              updated_pkgbuild = substitute_pkgrel(static_recipe[:pkgbuild], pkgrel)
              { "PKGBUILD" => updated_pkgbuild, ".SRCINFO" => generate_srcinfo!(updated_pkgbuild) }
            end
          else
            pkgbuild = render(
              package: pkg,
              version: version_str,
              pkgrel: pkgrel,
              contributor: account,
              manifest_path: manifest_path,
              url_base: url_base,
              commit: commit,
              git_url: git_url,
              repo_root: repo_root,
              template_path: template_path
            )
            srcinfo = generate_srcinfo!(pkgbuild)
            { "PKGBUILD" => pkgbuild, ".SRCINFO" => srcinfo }
          end
        end

        target_pkgrel = base_pkgrel
        desired_files = nil

        if !empty_repo && existing_files.key?("PKGBUILD")
          existing_pkgver, existing_pkgrel, existing_epoch = extract_existing_version(existing_files)
          existing_full_ver = existing_epoch > 0 ? "#{existing_epoch}:#{existing_pkgver}" : existing_pkgver
          cmp = compare_versions(target_full_ver, existing_full_ver)
          if cmp < 0
            Core.die("refusing to downgrade AUR package #{pkg} from #{existing_full_ver} to #{target_full_ver}")
          elsif cmp == 0
            candidate_files = render_pair.call(existing_pkgrel)
            if tracked_files_equal?(existing_files, candidate_files)
              Core.skipped("#{pkg} is already up to date at #{target_pkgver}-#{existing_pkgrel}")
              return { status: :unchanged, package: pkg, pkgver: target_pkgver, pkgrel: existing_pkgrel }
            end
            target_pkgrel = [existing_pkgrel + 1, base_pkgrel].max
            desired_files = render_pair.call(target_pkgrel)
          else
            target_pkgrel = base_pkgrel
            desired_files = render_pair.call(target_pkgrel)
          end
        else
          desired_files = render_pair.call(target_pkgrel)
        end

        if dry_run
          Core.note("Dry run: would publish #{pkg} #{target_pkgver}-#{target_pkgrel} to #{resolved_remote}")
          report_diffs(existing_files, desired_files)
          Core.success("dry run completed for #{pkg} #{target_pkgver}-#{target_pkgrel}")
          return { status: :dry_run, package: pkg, pkgver: target_pkgver, pkgrel: target_pkgrel }
        end

        Shell.capture!("git", "-C", repo_dir, "checkout", "-B", "master") if empty_repo

        desired_files.each do |rel_path, content|
          File.write(File.join(repo_dir, rel_path), content, encoding: "utf-8")
        end

        Shell.capture!("git", "-C", repo_dir, "add", "--", *desired_files.keys.sort)
        commit_message = empty_repo ? "Publish #{pkg} #{target_pkgver}-#{target_pkgrel}" : "Update #{pkg} to #{target_pkgver}-#{target_pkgrel}"
        commit_env = {
          "GIT_AUTHOR_NAME" => COMMIT_AUTHOR_NAME,
          "GIT_AUTHOR_EMAIL" => COMMIT_AUTHOR_EMAIL,
          "GIT_COMMITTER_NAME" => COMMIT_AUTHOR_NAME,
          "GIT_COMMITTER_EMAIL" => COMMIT_AUTHOR_EMAIL
        }
        Shell.capture!("git", "-C", repo_dir, "commit", "-m", commit_message, env: commit_env)
        with_git_ssh_env(resolved_remote, private_key: ssh_private_key) do |git_env|
          Shell.capture!("git", "-C", repo_dir, "push", "origin", "HEAD:refs/heads/master", env: git_env)
        end

        status = empty_repo ? :created : :updated
        Core.success("#{empty_repo ? 'published' : 'updated'} AUR package #{pkg} #{target_pkgver}-#{target_pkgrel}")
        { status: status, package: pkg, pkgver: target_pkgver, pkgrel: target_pkgrel }
      end
    end

    def compare_versions(left, right)
      if Core.command_available?("vercmp")
        out = Shell.capture!("vercmp", left.to_s, right.to_s).strip
        return out.to_i
      end

      alpm_vercmp(left.to_s, right.to_s)
    end

    # Pure-Ruby fallback matching libalpm's vercmp ([epoch:]pkgver[-pkgrel]) for hosts without vercmp.
    def alpm_vercmp(left, right)
      return 0 if left == right

      left_epoch, left_ver, left_rel = split_alpm_evr(left)
      right_epoch, right_ver, right_rel = split_alpm_evr(right)

      cmp = rpmvercmp(left_epoch, right_epoch)
      return cmp unless cmp == 0

      cmp = rpmvercmp(left_ver, right_ver)
      return cmp unless cmp == 0

      return 0 if left_rel.nil? || right_rel.nil?

      rpmvercmp(left_rel, right_rel)
    end

    def split_alpm_evr(raw)
      str = raw.to_s
      if str.include?(":")
        epoch, rest = str.split(":", 2)
        epoch = "0" if epoch.empty?
      else
        epoch = "0"
        rest = str
      end

      if rest.include?("-")
        idx = rest.rindex("-")
        ver = rest[0...idx]
        rel = rest[(idx + 1)..]
      else
        ver = rest
        rel = nil
      end
      [epoch, ver, rel]
    end

    def rpmvercmp(a, b)
      return 0 if a == b

      i = 0
      j = 0
      while i < a.length && j < b.length
        sep_a_start = i
        i += 1 while i < a.length && !a[i].match?(/[0-9A-Za-z]/)
        sep_b_start = j
        j += 1 while j < b.length && !b[j].match?(/[0-9A-Za-z]/)

        break if i >= a.length || j >= b.length

        if (i - sep_a_start) != (j - sep_b_start)
          return (i - sep_a_start) < (j - sep_b_start) ? -1 : 1
        end

        a_digit = a[i].match?(/[0-9]/)
        b_digit = b[j].match?(/[0-9]/)
        return a_digit ? 1 : -1 if a_digit != b_digit

        seg_a_start = i
        seg_b_start = j
        if a_digit
          i += 1 while i < a.length && a[i].match?(/[0-9]/)
          j += 1 while j < b.length && b[j].match?(/[0-9]/)
          seg_a = a[seg_a_start...i].sub(/\A0+/, "")
          seg_b = b[seg_b_start...j].sub(/\A0+/, "")
          return seg_a.length <=> seg_b.length unless seg_a.length == seg_b.length
          return seg_a <=> seg_b unless seg_a == seg_b
        else
          i += 1 while i < a.length && a[i].match?(/[A-Za-z]/)
          j += 1 while j < b.length && b[j].match?(/[A-Za-z]/)
          seg_a = a[seg_a_start...i]
          seg_b = b[seg_b_start...j]
          return seg_a <=> seg_b unless seg_a == seg_b
        end
      end

      return 0 if i >= a.length && j >= b.length
      if i >= a.length
        return b[j].match?(/[A-Za-z]/) ? 1 : -1
      end
      a[i].match?(/[A-Za-z]/) ? -1 : 1
    end

    def tracked_files_equal?(existing_files, desired_files)
      return false unless existing_files.keys.sort == desired_files.keys.sort

      desired_files.all? { |path, content| existing_files[path] == content }
    end

    def git_succeeds?(repo_dir, *args)
      _out, _err, status = Open3.capture3("git", "-C", repo_dir, *args)
      status.success?
    end

    def report_diffs(existing_files, desired_files)
      all_paths = (existing_files.keys + desired_files.keys).uniq.sort
      Core.with_temp_dir("aur-diff") do |dir|
        all_paths.each_with_index do |rel_path, idx|
          old_content = existing_files[rel_path].to_s
          new_content = desired_files[rel_path].to_s
          next if existing_files.key?(rel_path) && desired_files.key?(rel_path) && old_content == new_content

          old_path = File.join(dir, "old-#{idx}")
          new_path = File.join(dir, "new-#{idx}")
          File.write(old_path, old_content, encoding: "utf-8")
          File.write(new_path, new_content, encoding: "utf-8")
          diff_out, _err, _status = Open3.capture3("diff", "-u", "--label", "a/#{rel_path}", "--label", "b/#{rel_path}", old_path, new_path)
          $stderr.write(diff_out) unless diff_out.empty?
        end
      end
    end
  end
end
