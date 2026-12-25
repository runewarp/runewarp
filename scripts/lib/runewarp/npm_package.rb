# frozen_string_literal: true

require "rubygems/package"

module Runewarp
  module NpmPackage
    ROOT = File.expand_path("../../..", __dir__)
    MIN_VERSION = "0.4.0"
    TARGETS = %w[aarch64-apple-darwin aarch64-unknown-linux-musl x86_64-unknown-linux-musl].freeze
    Archives = ReleaseArchives

    module_function

    def rebuild!(version:, out:, repo_root: ROOT, repository: "runewarp/runewarp", expected_commit: nil, emit_json: true)
      tag = ReleaseMetadata.tag_from_version(version)
      unless ReleaseContract.since?(version, MIN_VERSION)
        Core.die("npm requires #{MIN_VERSION} or later; #{tag} is unsupported (0.3.0 is untouched)")
      end
      commit = ReleaseAssets.verified_remote_tag_commit!(repository, tag)
      if expected_commit && !expected_commit.empty? && commit != expected_commit
        Core.die("signed tag #{tag} resolves to #{commit}, expected #{expected_commit}")
      end
      unless Shell.capture!("git", "-C", repo_root, "rev-parse", "HEAD").strip == commit && Core.runewarp_version(repo_root) == version
        Core.die("check out the signed release commit #{commit} for #{tag}")
      end
      Shell.capture!("gh", "release", "verify", tag, "--repo", repository)
      Core.with_temp_dir("npm-release") do |dir|
        Shell.run!("gh", "release", "download", tag, "--repo", repository, "--dir", dir, out: $stderr)
        unless Dir.children(dir).sort == ReleaseAssets.expected_asset_names(version, include_image_record: true)
          Core.die("unexpected or missing release assets for #{tag}")
        end
        assets = ReleaseAssets.local_assets(dir, version)
        ReleaseAssets.verify_attestations!(assets, repository: repository, tag: tag, release_commit: commit)
        File.delete(File.join(dir, Archives.image_record_name(version)))
        metadata = pack!(dir: dir, out: out, repo_root: repo_root, emit_json: emit_json) do |path|
          candidate = { File.basename(path) => { path: path } }
          ReleaseAssets.verify_attestations!(candidate, repository: repository, tag: tag, release_commit: commit)
        end
        metadata.merge(version: version, tag: tag, commit: commit, path: File.join(out, metadata.fetch(:filename)))
      end
    end

    def pack!(dir:, out:, repo_root: ROOT, emit_json: true, &verify)
      version = Core.runewarp_version(repo_root)
      contract = ReleaseContract.for_source(repo_root)
      Core.die("npm requires #{MIN_VERSION} or later") unless contract.generation == :dual_license
      Core.section("Checking npm inputs for #{version}")
      Core.die("unexpected or missing release files") unless Dir.children(dir).sort == Archives.release_file_names(version)
      Dir.children(dir).each do |name|
        Core.die("#{name} must be a regular file") unless File.lstat(File.join(dir, name)).file?
      end
      Archives.verify_checksum_manifest!(dir, version)
      docs = Archives.release_docs(repo_root, contract)
      mtime = Archives.commit_time(repo_root)
      Core.with_temp_dir("runewarp-npm") do |scratch|
        stage = File.join(scratch, "package")
        Dir.mkdir(stage)
        Dir.mkdir(File.join(stage, "native"))
        TARGETS.each do |target|
          archive = File.join(dir, Archives.archive_name(version, target))
          binary = Archives.verify_archive_layout!(archive, version, target, docs, mtime, Archives.archive_units(contract, target))
          path = File.join(stage, "native", target)
          File.binwrite(path, binary)
          File.chmod(0o755, path)
          if Archives.linux_target?(target)
            Archives.verify_elf!(target, path)
          else
            # Little-endian MH_MAGIC_64, CPU_TYPE_ARM64 and MH_EXECUTE.
            magic, cpu, _, type = binary.unpack("V4")
            Core.die("expected arm64 Mach-O executable") unless [magic, cpu, type] == [0xfeedfacf, 0x100000c, 2]
          end
        end
        write_package!(stage, version, contract, repo_root: repo_root)
        build!(scratch, stage, version, out, repo_root: repo_root, emit_json: emit_json, &verify)
      end
    rescue Zlib::Error => error
      Core.die("invalid release archive: #{error.message}")
    end

    def write_package!(stage, version, contract, repo_root: ROOT)
      contract.license_files.each { |name, bytes| File.binwrite(File.join(stage, name), bytes) }
      FileUtils.cp(File.join(repo_root, "packaging/npm/runewarp"), stage)
      File.chmod(0o755, File.join(stage, "runewarp"))
      metadata = {
        name: "runewarp", version: version, description: Archives.cargo_description(repo_root),
        repository: { type: "git", url: "git+https://github.com/runewarp/runewarp.git" },
        license: contract.license, bin: { runewarp: "runewarp" }
      }
      File.write(File.join(stage, "package.json"), JSON.pretty_generate(metadata) + "\n")
      ref = version.end_with?("-dev") ? Shell.capture!("git", "-C", repo_root, "rev-parse", "HEAD").strip : "v#{version}"
      File.write(File.join(stage, "README.md"), <<~README)
        # Runewarp

        Run `runewarp run` to start an Endpoint. See `runewarp run --help` and the [matching documentation](https://github.com/runewarp/runewarp/tree/#{ref}#readme).

        Includes native executables for Apple silicon and Linux x64 and arm64 on glibc or musl. For ARMv7 use the [native archives](https://github.com/runewarp/runewarp/releases). Installation needs no scripts or extra downloads.

        For long-running services use the installed command. The launcher replaces itself with Runewarp. The outer `npx` process may not forward reload or termination signals.
      README
    end

    def npm_env(scratch)
      node = Shell.capture!("node", "-p", "process.execPath").strip
      env = ENV.keys.to_h { |key| [key, nil] }.merge(
        "HOME" => scratch, "PATH" => "#{File.dirname(node)}:/usr/bin:/bin",
        "npm_config_offline" => "true", "npm_config_ignore_scripts" => "true",
        "npm_config_audit" => "false", "npm_config_fund" => "false",
        "npm_config_update_notifier" => "false", "npm_config_globalconfig" => File.join(scratch, "empty.npmrc")
      )
      { "node" => "v26.13.0", "npm" => "11.20.0" }.each do |command, expected|
        actual = Shell.capture!(command, "--version", env: env, chdir: scratch).strip
        Core.die("expected #{command} #{expected}, found #{actual}") unless actual == expected
      end
      env
    end

    def build!(scratch, stage, version, out, repo_root: ROOT, emit_json: true, &verify)
      Core.section("Packing runewarp@#{version} twice")
      env = npm_env(scratch)
      name = "runewarp-#{version}.tgz"
      paths = %w[first second].map do |label|
        dest = File.join(scratch, label)
        Dir.mkdir(dest)
        Shell.capture!("npm", "pack", "--ignore-scripts", "--offline", "--pack-destination", dest, env: env, chdir: stage)
        File.join(dest, name)
      end
      Core.die("npm packs differ") unless FileUtils.compare_file(*paths)
      path = paths.first
      size = verify_pack!(path, stage)
      verify.call(path) if verify
      commit = Shell.capture!("git", "-C", repo_root, "rev-parse", "HEAD").strip
      smoke!(scratch, path, version, commit, env)
      FileUtils.mkdir_p(out)
      File.open(File.join(out, name), "wx") { |file| IO.copy_stream(path, file) }
      metadata = {
        filename: name, packed: File.size(path), unpacked: size,
        sha256: Digest::SHA256.file(path).hexdigest,
        integrity: "sha512-#{Digest::SHA512.file(path).base64digest}"
      }
      puts JSON.generate(metadata) if emit_json
      metadata
    end

    def smoke_candidate!(dir:, version:, commit:, sha256:)
      path = File.expand_path("runewarp-#{version}.tgz", dir)
      Core.die("missing npm candidate") unless File.file?(path)
      Core.die("npm digest mismatch") unless File.lstat(path).file? && Digest::SHA256.file(path).hexdigest == sha256
      Core.die("npm smoke requires an unprivileged user") if Process.euid.zero?
      Core.with_temp_dir("npm-smoke") do |scratch|
        smoke!(scratch, path, version, commit, npm_env(scratch))
      end
    end

    def smoke!(scratch, path, version, commit, env)
      Core.section("Installing and testing offline")
      install = File.join(scratch, "local install")
      Dir.mkdir(install)
      File.write(File.join(install, "package.json"), "{}")
      Shell.capture!("npm", "install", "--offline", "--ignore-scripts", path, env: env, chdir: install)
      expected = ImageLineage.expected_version_output(version, commit)
      launcher = File.join(install, "node_modules/.bin/runewarp")
      Core.die("missing installed launcher") unless File.symlink?(launcher) && File.executable?(launcher)
      [[launcher], %w[npx --offline --yes=false -- runewarp]].each do |command|
        probe = lambda do |*args|
          Shell.capture!(*command, *args, env: env, chdir: install)
        end
        actual = probe.call("--version").chomp
        Core.die("#{command.first}: expected #{expected}, got #{actual.inspect}") unless actual == expected
        Core.die("missing npm help") unless probe.call("--help").include?("Usage: runewarp ")
        Core.die("missing npm run help") unless probe.call("run", "--help").include?("Usage: runewarp run ")
        invalid = "no such * command"
        _, err, status = Open3.capture3(env, *command, invalid, chdir: install)
        Core.die("npm lost argument or exit status: #{err}") unless status.exitstatus == 2 && err.include?(invalid)
      end
      Core.success("Offline npm smoke passed")
    end

    def verify_pack!(path, stage)
      expected = %w[package.json README.md LICENSE-MIT LICENSE-APACHE runewarp] + TARGETS.map { |target| "native/#{target}" }
      size = 0
      Zlib::GzipReader.open(path) do |gzip|
        Gem::Package::TarReader.new(gzip).each do |entry|
          name = entry.full_name.delete_prefix("package/")
          mode = name == "runewarp" || name.start_with?("native/") ? 0o755 : 0o644
          unless entry.full_name == "package/#{name}" && expected.delete(name) && entry.file? && entry.header.mode == mode
            Core.die("unexpected npm entry or mode: #{entry.full_name} #{entry.header.mode.to_s(8)}")
          end
          Core.die("npm changed #{name}") unless entry.read == File.binread(File.join(stage, name))
          size += entry.size
        end
      end
      Core.die("missing npm files: #{expected.join(', ')}") unless expected.empty?
      size
    end
  end
end
