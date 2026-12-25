# frozen_string_literal: true

require "digest"
require "fileutils"
require "json"
require "open3"
require "stringio"
require "uri"
require "yaml"
require "zlib"

module Runewarp
  # Native release archives and Linux packages: source checks, deterministic packaging,
  # the SHA-256 manifest, per-target smoke tests, set verification and byte reuse.
  module ReleaseArchives
    module_function

    # Every release target with its platform, libc kind and Linux packages. libc is :macos,
    # :glibc (dynamically linked, at most GLIBC_FLOOR) or :musl_static (no program interpreter
    # and no shared libraries). packages holds the .deb and .rpm architectures, or nil for a
    # target that ships archives only. arm_cpu_arch is the ARM Tag_CPU_arch the whole binary
    # must carry, and qemu_cpu the CPU model qemu-user runs a target no runner executes.
    TARGET_SPECS = {
      "aarch64-apple-darwin" => { platform: "macOS (Apple silicon)", libc: :macos, packages: nil },
      "aarch64-unknown-linux-gnu" => {
        platform: "Linux ARM64", libc: :glibc, machine: "AArch64", interpreter: "/lib/ld-linux-aarch64.so.1",
        docker_platform: "linux/arm64", packages: { deb_arch: "arm64", rpm_arch: "aarch64", nfpm_arch: "arm64" }
      },
      "x86_64-unknown-linux-gnu" => {
        platform: "Linux x86-64", libc: :glibc, machine: "Advanced Micro Devices X86-64", interpreter: "/lib64/ld-linux-x86-64.so.2",
        docker_platform: "linux/amd64", packages: { deb_arch: "amd64", rpm_arch: "x86_64", nfpm_arch: "amd64" }
      },
      "aarch64-unknown-linux-musl" => { platform: "Linux ARM64", libc: :musl_static, machine: "AArch64", docker_platform: "linux/arm64", packages: nil },
      "x86_64-unknown-linux-musl" => { platform: "Linux x86-64", libc: :musl_static, machine: "Advanced Micro Devices X86-64", docker_platform: "linux/amd64", packages: nil },
      # Raspberry Pi OS uses armhf for ARMv6 boards too, so armv7 ships no .deb that apt
      # would install on a Pi Zero or Pi 1. cortex-a7 is the Pi 2's CPU.
      "armv7-unknown-linux-gnueabihf" => {
        platform: "Linux ARMv7 (Raspberry Pi 2 and later, 32-bit)", libc: :glibc, machine: "ARM", interpreter: "/lib/ld-linux-armhf.so.3",
        arm_cpu_arch: "v7", qemu_cpu: "cortex-a7", docker_platform: "linux/arm/v7", packages: nil
      }
    }.freeze
    PRE_MUSL_TARGETS = %w[aarch64-apple-darwin aarch64-unknown-linux-gnu x86_64-unknown-linux-gnu].freeze
    # Release generations: the targets a release ships, keyed by the first version that ships
    # them, oldest first. Packaging, verification, Publish recovery and published-package
    # verification all pick the generation from the release version, so a release cut before
    # a target was added still checks against its own exact set. The musl and armv7 targets
    # both first ship in 0.4.0, so they share one generation.
    GENERATIONS = [
      { name: :pre_musl, since: "0.0.0", targets: PRE_MUSL_TARGETS },
      {
        name: :musl_armv7, since: "0.4.0",
        targets: (PRE_MUSL_TARGETS + %w[aarch64-unknown-linux-musl x86_64-unknown-linux-musl armv7-unknown-linux-gnueabihf]).freeze
      }
    ].freeze
    PACKAGE_TARGETS = TARGET_SPECS.map do |target, spec|
      [target, spec[:packages].merge(docker_platform: spec.fetch(:docker_platform))] if spec[:packages]
    end.compact.to_h.freeze
    DOC_FILES = %w[CHANGELOG.md README.md].freeze
    DEB_COPYRIGHT_INTRO = "Runewarp is licensed under either of the Apache License, Version 2.0 or the MIT license, at your option. Both texts follow.\n"
    BINARY_NAME = "runewarp"
    BINARY_ARTIFACT_PREFIX = "release-binary-"
    GLIBC_FLOOR = "2.31"
    MACOS_MINIMUM = "11.0"
    NFPM_CONFIG_PATH = "packaging/nfpm.yaml"
    DEFAULT_NFPM_CONFIG = File.expand_path("../../../#{NFPM_CONFIG_PATH}", __dir__)
    RPM_RELEASE = YAML.safe_load(File.read(DEFAULT_NFPM_CONFIG, encoding: "utf-8")).fetch("rpm_release").to_s.freeze
    ALLOWED_NEEDED = %w[
      libc.so.6 libm.so.6 libgcc_s.so.1 libpthread.so.0 libdl.so.2 librt.so.1
      ld-linux-x86-64.so.2 ld-linux-aarch64.so.1 ld-linux-armhf.so.3
    ].freeze
    # Clean runtime images at the glibc floor (Debian 11) and on current distros.
    DEB_SMOKE_IMAGES = %w[debian:11 debian:13 ubuntu:26.04].freeze
    RPM_SMOKE_IMAGES = %w[rockylinux/rockylinux:9 fedora:latest].freeze
    SMOKE_IMAGES = (DEB_SMOKE_IMAGES + RPM_SMOKE_IMAGES).freeze
    # A static musl binary must run on Alpine and on the oldest supported glibc distro.
    MUSL_SMOKE_IMAGES = %w[alpine:3.23 debian:11].freeze
    # The armv7 binary runs in Raspberry Pi OS Bullseye and Debian 11 armhf, both at the floor.
    ARMV7_SMOKE_IMAGES = [RaspiosRootfs::IMAGE, "debian:11"].freeze
    RELEASE_WORKFLOW_PATH = ".github/workflows/release.yml"

    def archive_name(version, target)
      "runewarp-#{version}-#{target}.tar.gz"
    end

    def package_version(version)
      version.sub(/-dev\z/, "~dev")
    end

    def deb_name(version, target)
      "runewarp_#{package_version(version)}_#{PACKAGE_TARGETS.fetch(target).fetch(:deb_arch)}.deb"
    end

    def rpm_name(version, target, rpm_release: RPM_RELEASE)
      "runewarp-#{package_version(version)}-#{rpm_release}.#{PACKAGE_TARGETS.fetch(target).fetch(:rpm_arch)}.rpm"
    end

    def generation(version)
      number = ReleaseContract.release_number(version)
      GENERATIONS.select { |candidate| (number <=> ReleaseContract.release_number(candidate[:since])) >= 0 }.last
    end

    # The archive targets a release of this version ships, sorted.
    def targets(version)
      generation(version).fetch(:targets).sort
    end

    def package_targets(version)
      targets(version).select { |target| PACKAGE_TARGETS.key?(target) }
    end

    def linux_targets(version)
      targets(version).reject { |target| TARGET_SPECS.fetch(target)[:libc] == :macos }
    end

    def package_names(version)
      package_targets(version).flat_map { |target| [deb_name(version, target), rpm_name(version, target)] }.sort
    end

    def asset_names(version)
      (targets(version).map { |target| archive_name(version, target) } + package_names(version)).sort
    end

    def manifest_name(version)
      "runewarp-#{version}-sha256sums.txt"
    end

    def image_record_name(version)
      "runewarp-#{version}-image.txt"
    end

    def release_file_names(version)
      (asset_names(version) + [manifest_name(version)]).sort
    end

    def bundle_name(workflow_mode, tag)
      "#{workflow_mode == 'rehearsal' ? 'rehearsal' : 'release'}-archives-#{tag}"
    end

    # Source identity

    def describe_source!(repo_root:, github_output:)
      commit = Shell.capture!("git", "-C", repo_root, "rev-parse", "HEAD").strip
      version = Core.runewarp_version(repo_root)
      Core.die("failed to read version from #{File.join(repo_root, 'Cargo.toml')}") if version.nil? || version.empty?

      Core.write_github_output(github_output, "release_commit", commit)
      Core.write_github_output(github_output, "release_version", version)
      Core.write_github_output(github_output, "cargo_lock_sha256", cargo_lock_sha256(repo_root))
    end

    def check_source!(repo_root:, commit:, version:, cargo_lock_sha256:)
      Core.section("Checking release source")
      Core.die("--commit must be a full 40-character commit SHA, got #{commit}") unless commit.match?(/\A\h{40}\z/)

      head = Shell.capture!("git", "-C", repo_root, "rev-parse", "HEAD").strip
      Core.die("release source is at #{head}, expected #{commit}") unless head == commit
      Core.note("Commit: #{head}")

      cargo_version = Core.runewarp_version(repo_root)
      Core.die("Cargo version is #{cargo_version}, expected #{version}") unless cargo_version == version
      Core.note("Cargo version: #{cargo_version}")

      lock_hash = cargo_lock_sha256(repo_root)
      Core.die("Cargo.lock SHA-256 is #{lock_hash}, expected #{cargo_lock_sha256}") unless lock_hash == cargo_lock_sha256
      Core.note("Cargo.lock SHA-256: #{lock_hash}")

      Core.success("release source matches the gate")
    end

    def cargo_lock_sha256(repo_root)
      path = File.join(repo_root, "Cargo.lock")
      Core.die("Cargo.lock is required at #{path}") unless File.file?(path)

      Digest::SHA256.file(path).hexdigest
    end

    def commit_time(repo_root)
      Integer(Shell.capture!("git", "-C", repo_root, "log", "-1", "--format=%ct", "HEAD").strip)
    end

    def cargo_description(repo_root)
      cargo_toml = File.read(File.join(repo_root, "Cargo.toml"), encoding: "utf-8")
      match = cargo_toml.match(/^\s*description\s*=\s*"([^"]+)"/)
      description = match&.captures&.first
      Core.die("failed to read description from #{File.join(repo_root, 'Cargo.toml')}") if description.nil? || description.empty?

      description
    end

    def load_nfpm_base(repo_root)
      path = File.join(repo_root, NFPM_CONFIG_PATH)
      Core.die("packaging config is required at #{path}") unless File.file?(path)

      config = YAML.safe_load(File.read(path, encoding: "utf-8"))
      Core.die("packaging config #{path} must be a YAML mapping") unless config.is_a?(Hash)
      %w[name platform section priority maintainer homepage license rpm_release].each do |key|
        Core.die("packaging config #{path} is missing #{key}") if config[key].to_s.empty?
      end
      rpm = config["rpm"]
      Core.die("packaging config #{path} is missing rpm.packager or rpm.buildhost") unless rpm.is_a?(Hash) && !rpm["packager"].to_s.empty? && !rpm["buildhost"].to_s.empty?

      config
    end

    def package_depends(format, needed)
      Core.die("Linux binary does not declare libc.so.6 in DT_NEEDED") unless needed.include?("libc.so.6")

      case format
      when :deb
        deps = ["libc6 (>= #{GLIBC_FLOOR})"]
        deps << "libgcc-s1" if needed.include?("libgcc_s.so.1")
        deps
      when :rpm
        deps = ["glibc >= #{GLIBC_FLOOR}"]
        deps << "libgcc" if needed.include?("libgcc_s.so.1")
        deps
      else
        Core.die("unknown package format #{format}")
      end
    end

    # Packaging

    # Packages each built binary into archives and Linux .deb/.rpm packages, twice
    # from independently staged inputs, and fails unless both builds match byte for
    # byte; then writes the manifest covering every asset of the release generation.
    def package!(repo_root:, binaries_dir:, version:, out_dir:)
      Core.section("Packaging release archives and Linux packages")
      binaries = binary_paths(binaries_dir, version)
      mtime = commit_time(repo_root)
      contract = ReleaseContract.for_source(repo_root)
      docs = release_docs(repo_root, contract)
      Core.note("Release contract: #{contract.generation}")
      Core.note("Release generation: #{generation(version).fetch(:name)}")
      FileUtils.mkdir_p(out_dir)

      targets(version).each do |target|
        binary = File.binread(binaries.fetch(target))
        units = archive_units(contract, target)
        archive = archive_bytes(version, target, binary, docs, mtime, units)
        Core.die("packaging #{target} twice gave different bytes") unless archive == archive_bytes(version, target, binary, docs, mtime, units)

        File.binwrite(File.join(out_dir, archive_name(version, target)), archive)
        Core.note("#{archive_name(version, target)}: sha256 #{Digest::SHA256.hexdigest(archive)}")
      end

      package_linux_packages!(repo_root: repo_root, binaries: binaries, version: version, out_dir: out_dir, docs: docs, mtime: mtime, contract: contract)

      File.write(File.join(out_dir, manifest_name(version)), manifest(out_dir, version))
      Core.success("packaged #{targets(version).length} deterministic release archives and #{package_names(version).length} Linux packages")
    end

    # The docs and license files every archive holds at its top level.
    def release_docs(repo_root, contract)
      DOC_FILES.to_h { |name| [name, File.binread(File.join(repo_root, name))] }.merge(contract.license_files)
    end

    # Where each package installs its license, path => bytes: one copyright file in a .deb,
    # each license file in an .rpm.
    def package_licenses(format, contract)
      case format
      when :deb
        { "/usr/share/doc/runewarp/copyright" => deb_copyright(contract.license_files) }
      when :rpm
        contract.license_files.transform_keys { |name| "/usr/share/licenses/runewarp/#{name}" }
      else
        Core.die("unknown package format #{format}")
      end
    end

    def deb_copyright(license_files)
      return license_files.values.first if license_files.length == 1

      [DEB_COPYRIGHT_INTRO, *license_files.values].join("\n")
    end

    def package_linux_packages!(repo_root:, binaries:, version:, out_dir:, docs:, mtime:, contract:)
      nfpm_base = load_nfpm_base(repo_root)
      description = cargo_description(repo_root)
      rpm_release = nfpm_base.fetch("rpm_release").to_s

      Core.with_temp_dir("release-packages-build") do |scratch|
        package_targets(version).each do |target|
          binary_path = binaries.fetch(target)
          binary = File.binread(binary_path)
          elf = verify_elf!(target, binary_path)

          [:deb, :rpm].each do |format|
            name = format == :deb ? deb_name(version, target) : rpm_name(version, target, rpm_release: rpm_release)
            depends = package_depends(format, elf.fetch(:needed))
            licenses = package_licenses(format, contract)
            first = build_package_once(
              format: format, target: target, version: version, mtime: mtime,
              description: description, nfpm_base: nfpm_base, depends: depends,
              binary: binary, docs: docs, units: contract.systemd_units, licenses: licenses, scratch: scratch, label: "#{target}-#{format}-a",
              stage_mtime: mtime - 600, stage_binary_mode: 0o644
            )
            second = build_package_once(
              format: format, target: target, version: version, mtime: mtime,
              description: description, nfpm_base: nfpm_base, depends: depends,
              binary: binary, docs: docs, units: contract.systemd_units, licenses: licenses, scratch: scratch, label: "#{target}-#{format}-b",
              stage_mtime: mtime + 600, stage_binary_mode: 0o700
            )
            Core.die("packaging #{name} twice gave different bytes") unless first == second

            File.binwrite(File.join(out_dir, name), first)
            Core.note("#{name}: sha256 #{Digest::SHA256.hexdigest(first)}")
          end
        end
      end
    end

    def build_package_once(format:, target:, version:, mtime:, description:, nfpm_base:, depends:, binary:, docs:, units:, licenses:, scratch:, label:, stage_mtime:, stage_binary_mode:)
      stage_dir = File.join(scratch, label)
      FileUtils.mkdir_p(stage_dir)

      staged_binary = File.join(stage_dir, BINARY_NAME)
      File.binwrite(staged_binary, binary)
      File.chmod(stage_binary_mode, staged_binary)
      File.utime(stage_mtime, stage_mtime, staged_binary)

      docs.merge(licenses.transform_keys { |path| File.basename(path) }).each do |doc_name, bytes|
        doc_path = File.join(stage_dir, doc_name)
        File.binwrite(doc_path, bytes)
        File.chmod(0o644, doc_path)
        File.utime(stage_mtime, stage_mtime, doc_path)
      end

      units.each do |unit, bytes|
        unit_path = File.join(stage_dir, unit)
        File.binwrite(unit_path, bytes)
        File.chmod(0o644, unit_path)
        File.utime(stage_mtime, stage_mtime, unit_path)
      end

      config = nfpm_config_for(
        format: format, target: target, version: version, mtime: mtime,
        description: description, nfpm_base: nfpm_base, depends: depends, stage_dir: stage_dir, units: units.keys, licenses: licenses.keys
      )
      config_path = File.join(stage_dir, "nfpm.yaml")
      File.write(config_path, YAML.dump(config))

      out_path = File.join(stage_dir, "out.#{format}")
      Shell.capture!("nfpm", "package", "--config", config_path, "--packager", format.to_s, "--target", out_path)
      File.binread(out_path)
    end

    def nfpm_config_for(format:, target:, version:, mtime:, description:, nfpm_base:, depends:, stage_dir:, units:, licenses:)
      config = {
        "name" => nfpm_base.fetch("name"),
        "arch" => PACKAGE_TARGETS.fetch(target).fetch(:nfpm_arch),
        "platform" => nfpm_base.fetch("platform"),
        "version" => package_version(version),
        "section" => nfpm_base.fetch("section"),
        "priority" => nfpm_base.fetch("priority"),
        "maintainer" => nfpm_base.fetch("maintainer"),
        "description" => description,
        "homepage" => nfpm_base.fetch("homepage"),
        "license" => nfpm_base.fetch("license"),
        "mtime" => Time.at(mtime).utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "depends" => depends,
        "contents" => package_contents(format, stage_dir, units, licenses)
      }
      if format == :deb
        config["deb"] = {
          "fields" => {
            "License" => nfpm_base.fetch("license")
          }
        }
      elsif format == :rpm
        config["release"] = nfpm_base.fetch("rpm_release").to_s
        config["rpm"] = {
          "packager" => nfpm_base.fetch("rpm").fetch("packager"),
          "buildhost" => nfpm_base.fetch("rpm").fetch("buildhost"),
          "group" => nfpm_base.fetch("section"),
          "summary" => description
        }
      end
      config
    end

    # Units install as plain files: not conffiles, since operators customize them with
    # drop-ins, and with no maintainer script to enable, start or reload anything.
    def package_contents(format, stage_dir, units, licenses)
      file_info = ->(mode) { { "mode" => mode, "owner" => "root", "group" => "root" } }
      binary_entry = {
        "src" => File.join(stage_dir, BINARY_NAME),
        "dst" => "/usr/bin/#{BINARY_NAME}",
        "file_info" => file_info.(0o755)
      }
      unit_entries = units.map do |unit|
        { "src" => File.join(stage_dir, unit), "dst" => "#{ReleaseContract::SYSTEMD_UNIT_DIR}/#{unit}", "file_info" => file_info.(0o644) }
      end
      case format
      when :deb
        [
          binary_entry,
          *unit_entries,
          { "src" => File.join(stage_dir, "CHANGELOG.md"), "dst" => "/usr/share/doc/runewarp/CHANGELOG.md", "file_info" => file_info.(0o644) },
          { "src" => File.join(stage_dir, "README.md"), "dst" => "/usr/share/doc/runewarp/README.md", "file_info" => file_info.(0o644) },
          *licenses.map { |path| { "src" => File.join(stage_dir, File.basename(path)), "dst" => path, "file_info" => file_info.(0o644) } }
        ]
      when :rpm
        [
          binary_entry,
          *unit_entries,
          { "src" => File.join(stage_dir, "CHANGELOG.md"), "dst" => "/usr/share/doc/runewarp/CHANGELOG.md", "type" => "doc", "file_info" => file_info.(0o644) },
          { "src" => File.join(stage_dir, "README.md"), "dst" => "/usr/share/doc/runewarp/README.md", "type" => "doc", "file_info" => file_info.(0o644) },
          *licenses.map { |path| { "src" => File.join(stage_dir, File.basename(path)), "dst" => path, "type" => "license", "file_info" => file_info.(0o644) } }
        ]
      else
        Core.die("unknown package format #{format}")
      end
    end

    def binary_paths(binaries_dir, version)
      entries = Dir.children(binaries_dir).sort
      expected = targets(version).map { |target| "#{BINARY_ARTIFACT_PREFIX}#{target}" }
      missing = targets(version).reject { |target| entries.include?("#{BINARY_ARTIFACT_PREFIX}#{target}") }
      extra = entries - expected
      Core.die("missing release binaries for #{missing.join(', ')}") unless missing.empty?
      Core.die("unexpected release binaries: #{extra.join(', ')}") unless extra.empty?

      targets(version).to_h do |target|
        path = File.join(binaries_dir, "#{BINARY_ARTIFACT_PREFIX}#{target}", BINARY_NAME)
        Core.die("#{path} is missing") unless File.file?(path)

        [target, path]
      end
    end

    # Only Linux archives carry the systemd units.
    def archive_units(contract, target)
      linux_target?(target) ? contract.systemd_units : {}
    end

    def linux_target?(target)
      TARGET_SPECS.fetch(target)[:libc] != :macos
    end

    def archive_bytes(version, target, binary, docs, mtime, units = {})
      gzip(tar_bytes(version, target, binary, docs, mtime, units), mtime)
    end

    # A ustar stream with entries sorted by name, uid and gid 0, and every mtime set to the
    # release commit time, so one binary always packages to the same bytes.
    def tar_bytes(version, target, binary, docs, mtime, units = {})
      tar = +"".b
      archive_entries(version, target, binary, docs, units).each do |name, mode, data|
        tar << tar_header(name, mode, data, mtime)
        next if data.nil?

        tar << data.b
        tar << ("\0" * ((512 - (data.bytesize % 512)) % 512))
      end
      tar << ("\0" * 1024)
    end

    def archive_entries(version, target, binary, docs, units)
      root = archive_root(version, target)
      entries = [["#{root}/", 0o755, nil], ["#{root}/#{BINARY_NAME}", 0o755, binary]]
      docs.each { |name, data| entries << ["#{root}/#{name}", 0o644, data] }
      unless units.empty?
        entries << ["#{root}/systemd/", 0o755, nil]
        units.each { |unit, data| entries << ["#{root}/systemd/#{unit}", 0o644, data] }
      end
      entries.sort_by(&:first)
    end

    def archive_root(version, target)
      "runewarp-#{version}-#{target}"
    end

    def tar_header(name, mode, data, mtime)
      Core.die("archive entry name is too long: #{name}") if name.bytesize > 100

      fields = [
        name.ljust(100, "\0"),
        format("%07o\0", mode),
        format("%07o\0", 0),
        format("%07o\0", 0),
        format("%011o\0", data.nil? ? 0 : data.bytesize),
        format("%011o\0", mtime),
        " " * 8,
        data.nil? ? "5" : "0",
        "\0" * 100,
        "ustar\0",
        "00",
        "root".ljust(32, "\0"),
        "root".ljust(32, "\0"),
        format("%07o\0", 0),
        format("%07o\0", 0),
        "\0" * 155,
        "\0" * 12
      ]
      header = fields.join.b
      checksum = header.bytes.sum
      header[148, 8] = format("%06o\0 ", checksum)
      header
    end

    def gzip(data, mtime)
      io = StringIO.new(+"".b)
      writer = Zlib::GzipWriter.new(io, Zlib::BEST_COMPRESSION)
      writer.mtime = mtime
      writer.write(data)
      writer.finish
      io.string
    end

    def manifest(dir, version)
      asset_names(version).map do |name|
        "#{Digest::SHA256.file(File.join(dir, name)).hexdigest}  #{name}\n"
      end.join
    end

    # Verification

    # Checks a complete archive set: exactly the expected files, the manifest, each
    # archive's layout, modes and ownership, byte equality of a fresh repackaging,
    # the extracted executable mode, ELF properties of the Linux binaries, the systemd
    # units the release source's contract requires and, for run_target, the exact
    # --version output of the extracted binary.
    def verify!(dir:, repo_root:, version:, commit:, run_target: nil)
      Core.section("Verifying release archives")
      present = Dir.children(dir).sort
      expected = release_file_names(version)
      Core.die("missing release files: #{(expected - present).join(', ')}") unless (expected - present).empty?
      Core.die("unexpected release files: #{(present - expected).join(', ')}") unless (present - expected).empty?

      Core.die("#{manifest_name(version)} does not match the archives") unless File.read(File.join(dir, manifest_name(version))) == manifest(dir, version)
      Core.note("#{manifest_name(version)} matches every archive")

      mtime = commit_time(repo_root)
      contract = ReleaseContract.for_source(repo_root)
      docs = release_docs(repo_root, contract)
      Core.note("Release contract: #{contract.generation}")
      nfpm_base = load_nfpm_base(repo_root)
      description = cargo_description(repo_root)
      linux_binaries = {}
      linux_elfs = {}

      Core.note("Release generation: #{generation(version).fetch(:name)}")

      Core.with_temp_dir("release-archives-verify") do |scratch|
        targets(version).each do |target|
          archive = File.join(dir, archive_name(version, target))
          binary = verify_archive_layout!(archive, version, target, docs, mtime, archive_units(contract, target))
          binary_path = verify_extracted_binary!(archive, version, target, scratch)
          Core.die("#{archive_name(version, target)} extracted a different binary") unless File.binread(binary_path) == binary
          if linux_target?(target)
            linux_binaries[target] = binary
            linux_elfs[target] = verify_elf!(target, binary_path)
          end
          if target == run_target
            line = check_version_output!(target, [binary_path, "--version"], version, commit)
            Core.note("#{target} --version: #{line}")
          end
        end

        package_targets(version).each do |target|
          expected_binary = linux_binaries.fetch(target)
          needed = linux_elfs.fetch(target).fetch(:needed)
          verify_deb!(
            path: File.join(dir, deb_name(version, target)),
            target: target, version: version, nfpm_base: nfpm_base,
            description: description, needed: needed,
            expected_binary: expected_binary, docs: docs, units: contract.systemd_units, licenses: package_licenses(:deb, contract), scratch: scratch
          )
          verify_rpm!(
            path: File.join(dir, rpm_name(version, target, rpm_release: nfpm_base.fetch("rpm_release").to_s)),
            target: target, version: version, nfpm_base: nfpm_base,
            description: description, needed: needed,
            expected_binary: expected_binary, docs: docs, units: contract.systemd_units, licenses: package_licenses(:rpm, contract), scratch: scratch
          )
        end
      end

      Core.success("release archives are verified")
    end

    def verify_deb!(path:, target:, version:, nfpm_base:, description:, needed:, expected_binary:, docs:, units:, licenses:, scratch:)
      name = File.basename(path)
      expected_arch = PACKAGE_TARGETS.fetch(target).fetch(:deb_arch)
      expected_deps = package_depends(:deb, needed).join(", ")
      expected_headers = {
        "Package" => nfpm_base.fetch("name"),
        "Version" => package_version(version),
        "Architecture" => expected_arch,
        "Maintainer" => nfpm_base.fetch("maintainer"),
        "Homepage" => nfpm_base.fetch("homepage"),
        "Section" => nfpm_base.fetch("section"),
        "License" => nfpm_base.fetch("license"),
        "Depends" => expected_deps,
        "Description" => description
      }

      raw_fields = Shell.capture!("dpkg-deb", "-f", path, *expected_headers.keys)
      actual_headers = {}
      raw_fields.each_line do |line|
        key, value = line.chomp.split(/:\s*/, 2)
        actual_headers[key] = value if key && !value.nil?
      end
      expected_headers.each do |key, expected_value|
        actual = actual_headers[key]
        Core.die("#{name}: header #{key} is #{actual.inspect}, expected #{expected_value.inspect}") unless actual == expected_value
      end

      ctrl_dir = File.join(scratch, "deb-ctrl-#{expected_arch}")
      Shell.capture!("dpkg-deb", "-e", path, ctrl_dir)
      ctrl_files = Dir.children(ctrl_dir).sort
      Core.die("#{name}: control archive contains #{ctrl_files.join(', ')}, expected only control, md5sums") unless ctrl_files == %w[control md5sums]

      expected_files = {
        "./usr/bin/#{BINARY_NAME}" => "-rwxr-xr-x",
        "./usr/share/doc/runewarp/CHANGELOG.md" => "-rw-r--r--",
        "./usr/share/doc/runewarp/README.md" => "-rw-r--r--"
      }
      licenses.each_key { |license| expected_files[".#{license}"] = "-rw-r--r--" }
      units.each_key { |unit| expected_files[".#{ReleaseContract::SYSTEMD_UNIT_DIR}/#{unit}"] = "-rw-r--r--" }
      allowed_dirs = %w[./ ./usr/ ./usr/bin/ ./usr/share/ ./usr/share/doc/ ./usr/share/doc/runewarp/]
      allowed_dirs += %w[./usr/lib/ ./usr/lib/systemd/ ./usr/lib/systemd/system/] unless units.empty?
      seen_files = {}
      Shell.capture!("dpkg-deb", "-c", path).each_line do |line|
        next if line.strip.empty?

        perms, owner_group, _size, _date, _time, entry_path = line.strip.split(/\s+/, 6)
        Core.die("#{name}: #{entry_path} is owned by #{owner_group}, expected root/root") unless owner_group == "root/root"
        if perms.start_with?("d")
          Core.die("#{name}: unexpected directory #{entry_path}") unless allowed_dirs.include?(entry_path)
          Core.die("#{name}: directory #{entry_path} has mode #{perms}, expected drwxr-xr-x") unless perms == "drwxr-xr-x"
        elsif perms.start_with?("-")
          seen_files[entry_path] = perms
        else
          Core.die("#{name}: unexpected non-regular entry #{entry_path} (#{perms})")
        end
      end
      Core.die("#{name}: file list #{seen_files.keys.sort.join(', ')} differs from expected #{expected_files.keys.sort.join(', ')}") unless seen_files.keys.sort == expected_files.keys.sort
      expected_files.each do |entry_path, expected_perms|
        Core.die("#{name}: #{entry_path} has mode #{seen_files[entry_path]}, expected #{expected_perms}") unless seen_files[entry_path] == expected_perms
      end

      extract_dir = File.join(scratch, "deb-extract-#{expected_arch}")
      FileUtils.mkdir_p(extract_dir)
      Shell.capture!("dpkg-deb", "-x", path, extract_dir)
      verify_extracted_package_bytes!(
        name: name, extract_dir: extract_dir, expected_binary: expected_binary, docs: docs, units: units, licenses: licenses
      )
      Core.note("#{name}: headers, layout, absence of scripts and payload match")
    end

    def verify_rpm!(path:, target:, version:, nfpm_base:, description:, needed:, expected_binary:, docs:, units:, licenses:, scratch:)
      name = File.basename(path)
      expected_arch = PACKAGE_TARGETS.fetch(target).fetch(:rpm_arch)
      rpm_meta = nfpm_base.fetch("rpm")
      qf = "%{NAME}\n%{VERSION}\n%{RELEASE}\n%{ARCH}\n%{PACKAGER}\n%{URL}\n%{LICENSE}\n%{GROUP}\n%{SUMMARY}\n%{BUILDHOST}\n%{DESCRIPTION}"
      values = Shell.capture!("rpm", "-qp", "--qf", qf, path).split("\n", 11)
      expected_fields = {
        "NAME" => nfpm_base.fetch("name"),
        "VERSION" => package_version(version),
        "RELEASE" => nfpm_base.fetch("rpm_release").to_s,
        "ARCH" => expected_arch,
        "PACKAGER" => rpm_meta.fetch("packager"),
        "URL" => nfpm_base.fetch("homepage"),
        "LICENSE" => nfpm_base.fetch("license"),
        "GROUP" => nfpm_base.fetch("section"),
        "SUMMARY" => description,
        "BUILDHOST" => rpm_meta.fetch("buildhost"),
        "DESCRIPTION" => description
      }
      expected_fields.each_with_index do |(field, expected_value), index|
        actual = values[index].to_s.strip
        Core.die("#{name}: header #{field} is #{actual.inspect}, expected #{expected_value.inspect}") unless actual == expected_value
      end

      actual_requires = Shell.capture!("rpm", "-qp", "--requires", path).lines.map(&:strip).reject { |line| line.empty? || line.start_with?("rpmlib(") }.sort
      expected_requires = package_depends(:rpm, needed).sort
      Core.die("#{name}: Requires are #{actual_requires.join(', ')}, expected #{expected_requires.join(', ')}") unless actual_requires == expected_requires

      scripts = Shell.capture!("rpm", "-qp", "--scripts", path).strip
      Core.die("#{name}: unexpected RPM scripts present") unless scripts.empty?
      triggers = Shell.capture!("rpm", "-qp", "--triggers", path).strip
      Core.die("#{name}: unexpected RPM triggers present") unless triggers.empty?
      filetriggers = Shell.capture!("rpm", "-qp", "--filetriggers", path).strip
      Core.die("#{name}: unexpected RPM file triggers present") unless filetriggers.empty?

      expected_files = {
        "/usr/bin/#{BINARY_NAME}" => { mode: "100755", flags: "" },
        "/usr/share/doc/runewarp/CHANGELOG.md" => { mode: "100644", flags: "d" },
        "/usr/share/doc/runewarp/README.md" => { mode: "100644", flags: "d" }
      }
      licenses.each_key { |license| expected_files[license] = { mode: "100644", flags: "l" } }
      units.each_key { |unit| expected_files["#{ReleaseContract::SYSTEMD_UNIT_DIR}/#{unit}"] = { mode: "100644", flags: "" } }
      file_lines = Shell.capture!("rpm", "-qp", "--qf", "[%{FILENAMES}\t%{FILEUSERNAME}\t%{FILEGROUPNAME}\t%{FILEMODES:octal}\t%{FILEFLAGS:fflags}\n]", path)
      seen_files = {}
      file_lines.each_line do |line|
        next if line.strip.empty?

        entry_path, owner, group, mode, flags = line.chomp.split("\t", 5)
        Core.die("#{name}: #{entry_path} is owned by #{owner}/#{group}, expected root/root") unless owner == "root" && group == "root"
        seen_files[entry_path] = { mode: mode, flags: flags.to_s }
      end
      Core.die("#{name}: file list #{seen_files.keys.sort.join(', ')} differs from expected #{expected_files.keys.sort.join(', ')}") unless seen_files.keys.sort == expected_files.keys.sort
      expected_files.each do |entry_path, expected|
        actual = seen_files[entry_path]
        Core.die("#{name}: #{entry_path} has mode #{actual[:mode]}, expected #{expected[:mode]}") unless actual[:mode] == expected[:mode]
        Core.die("#{name}: #{entry_path} has file flags #{actual[:flags].inspect}, expected #{expected[:flags].inspect}") unless actual[:flags] == expected[:flags]
      end

      extract_dir = File.join(scratch, "rpm-extract-#{expected_arch}")
      FileUtils.mkdir_p(extract_dir)
      cpio_bytes, rpm2cpio_err, rpm2cpio_status = Open3.capture3("rpm2cpio", path, binmode: true)
      Core.die("#{name}: rpm2cpio failed: #{rpm2cpio_err.strip}") unless rpm2cpio_status.success?
      _cpio_out, cpio_err, cpio_status = Open3.capture3("cpio", "-idmu", chdir: extract_dir, stdin_data: cpio_bytes, binmode: true)
      Core.die("#{name}: cpio extraction failed: #{cpio_err.strip}") unless cpio_status.success?

      verify_extracted_package_bytes!(
        name: name, extract_dir: extract_dir, expected_binary: expected_binary, docs: docs, units: units, licenses: licenses
      )
      Core.note("#{name}: headers, layout, absence of scripts and payload match")
    end

    def verify_extracted_package_bytes!(name:, extract_dir:, expected_binary:, docs:, units:, licenses:)
      bin_path = File.join(extract_dir, "usr", "bin", BINARY_NAME)
      Core.die("#{name}: extracted binary is missing") unless File.file?(bin_path)
      Core.die("#{name}: binary differs from the archive binary") unless File.binread(bin_path) == expected_binary

      expected = {
        "usr/share/doc/runewarp/README.md" => docs.fetch("README.md"),
        "usr/share/doc/runewarp/CHANGELOG.md" => docs.fetch("CHANGELOG.md")
      }
      licenses.each { |license, bytes| expected[license.delete_prefix("/")] = bytes }
      units.each { |unit, bytes| expected["#{ReleaseContract::SYSTEMD_UNIT_DIR.delete_prefix('/')}/#{unit}"] = bytes }
      expected.each do |rel, expected_bytes|
        path = File.join(extract_dir, rel)
        Core.die("#{name}: #{rel} is missing") unless File.file?(path)
        Core.die("#{name}: #{rel} differs from the release source") unless File.binread(path) == expected_bytes
      end
    end

    # Checks names, modes, ownership and mtimes against the contract, then docs and units
    # against the release source. The binary is found by its path, since units sort after it.
    def verify_archive_layout!(archive, version, target, docs, mtime, units = {})
      name = File.basename(archive)
      tar = Zlib::GzipReader.open(archive) { |gzip| gzip.read.b }
      entries = read_tar(tar, name)
      root = archive_root(version, target)
      binary_name = "#{root}/#{BINARY_NAME}"
      binary = entries.find { |entry| entry[:name] == binary_name }&.fetch(:data)
      Core.die("#{name} has no #{binary_name}") if binary.nil?

      expected = archive_entries(version, target, binary, docs, units)
      expected_names = expected.map(&:first)
      actual_names = entries.map { |entry| entry[:name] }
      unless actual_names == expected_names
        missing = expected_names - actual_names
        extra = actual_names - expected_names
        detail = [("missing #{missing.join(', ')}" unless missing.empty?), ("unexpected #{extra.join(', ')}" unless extra.empty?)].compact
        detail = ["entries out of order"] if detail.empty?
        Core.die("#{name} holds #{actual_names.join(', ')}, expected #{expected_names.join(', ')} (#{detail.join('; ')})")
      end

      entries.zip(expected).each do |entry, (_entry_name, expected_mode, expected_data)|
        Core.die("#{name}: #{entry[:name]} has mode #{format('%04o', entry[:mode])}, expected #{format('%04o', expected_mode)}") unless entry[:mode] == expected_mode
        Core.die("#{name}: #{entry[:name]} is not owned by uid and gid 0") unless entry[:uid].zero? && entry[:gid].zero?
        Core.die("#{name}: #{entry[:name]} has mtime #{entry[:mtime]}, expected the commit time #{mtime}") unless entry[:mtime] == mtime
        next if expected_data.nil? || entry[:name] == binary_name

        Core.die("#{name}: #{entry[:name].delete_prefix("#{root}/")} differs from the release source") unless entry[:data] == expected_data
      end

      Core.die("#{name} does not match a fresh packaging of its own binary") unless tar == tar_bytes(version, target, binary, docs, mtime, units)
      Core.note("#{name}: layout, modes, #{'systemd units, ' unless units.empty?}docs and repackaging match")
      binary
    end

    def read_tar(tar, label)
      entries = []
      offset = 0
      while offset + 512 <= tar.bytesize
        header = tar.byteslice(offset, 512)
        break if header.bytes.all?(&:zero?)

        size = header.byteslice(124, 12).to_i(8)
        entries << {
          name: header.byteslice(0, 100).delete("\0"),
          mode: header.byteslice(100, 8).to_i(8),
          uid: header.byteslice(108, 8).to_i(8),
          gid: header.byteslice(116, 8).to_i(8),
          mtime: header.byteslice(136, 12).to_i(8),
          data: header.byteslice(156, 1) == "5" ? nil : tar.byteslice(offset + 512, size)
        }
        offset += 512 + (((size + 511) / 512) * 512)
      end
      Core.die("#{label} is not a readable tar archive") if entries.empty?

      entries
    end

    def verify_extracted_binary!(archive, version, target, scratch)
      destination = File.join(scratch, target)
      FileUtils.mkdir_p(destination)
      Shell.capture!("tar", "-xzf", archive, "-C", destination)
      path = File.join(destination, "runewarp-#{version}-#{target}", BINARY_NAME)
      mode = File.stat(path).mode & 0o777
      Core.die("#{File.basename(archive)} extracts #{BINARY_NAME} with mode #{format('%04o', mode)}, expected 0755") unless mode == 0o755

      path
    end

    def verify_elf!(target, binary_path)
      expected = TARGET_SPECS.fetch(target)
      arch_specific = expected[:arm_cpu_arch] ? ["--arch-specific"] : []
      report = Shell.capture!("readelf", "--file-header", "--program-headers", "--dynamic", "--version-info", *arch_specific, "--wide", binary_path)

      machine = report[/^\s*Machine:\s*(.+?)\s*$/, 1]
      Core.die("#{target}: ELF machine is #{machine}, expected #{expected[:machine]}") unless machine == expected[:machine]

      interpreter = report[/\[Requesting program interpreter: ([^\]]+)\]/, 1]
      needed = report.scan(/\(NEEDED\)\s+Shared library: \[([^\]]+)\]/).flatten
      return verify_static_elf!(target, machine, interpreter, needed) if expected.fetch(:libc) == :musl_static

      Core.die("#{target}: interpreter is #{interpreter}, expected #{expected[:interpreter]}") unless interpreter == expected[:interpreter]

      unexpected = needed - ALLOWED_NEEDED
      Core.die("#{target}: needs unexpected shared libraries: #{unexpected.join(', ')}") unless unexpected.empty?

      highest = report.scan(/\bName: GLIBC_(\d+(?:\.\d+)+)\b/).flatten.max_by { |found| Gem::Version.new(found) }
      Core.die("#{target}: no GLIBC symbol versions found") if highest.nil?
      Core.die("#{target}: requires GLIBC_#{highest}, above the #{GLIBC_FLOOR} floor") if Gem::Version.new(highest) > Gem::Version.new(GLIBC_FLOOR)
      verify_arm_attributes!(target, report, expected.fetch(:arm_cpu_arch)) if expected[:arm_cpu_arch]

      Core.note("#{target}: #{machine}, #{interpreter}, needs #{needed.join(' ')}")
      Core.note("#{target}: highest GLIBC symbol #{highest}")
      { machine: machine, interpreter: interpreter, needed: needed, highest_glibc: highest }
    end

    # An armhf binary must use the hard-float ABI and carry no instruction newer than its
    # architecture. The linker merges Tag_CPU_arch to the newest of every linked object, Rust
    # and bundled C alike, so the whole binary's value covers them all.
    def verify_arm_attributes!(target, report, cpu_arch)
      flags = report[/^\s*Flags:\s*(.+?)\s*$/, 1]
      Core.die("#{target}: ELF flags are #{flags}, expected the hard-float ABI") unless flags.to_s.include?("hard-float ABI")

      actual = report[/^\s*Tag_CPU_arch:\s*(\S+)\s*$/, 1]
      Core.die("#{target}: Tag_CPU_arch is #{actual || 'missing'}, expected #{cpu_arch} (no instructions newer than ARM#{cpu_arch})") unless actual == cpu_arch

      Core.note("#{target}: hard-float ABI, Tag_CPU_arch #{actual}")
    end

    # A static musl binary runs on any Linux distribution only if it asks the kernel for no
    # program interpreter (PT_INTERP) and the loader for no shared library (DT_NEEDED).
    def verify_static_elf!(target, machine, interpreter, needed)
      Core.die("#{target}: has program interpreter #{interpreter}, expected a static binary") unless interpreter.nil?
      Core.die("#{target}: needs shared libraries #{needed.join(', ')}, expected a static binary") unless needed.empty?

      Core.note("#{target}: #{machine}, static, no program interpreter or shared libraries")
      { machine: machine, interpreter: nil, needed: [], highest_glibc: nil }
    end

    # Smoke tests

    def smoke!(target:, binary:, version:, commit:)
      Core.section("Smoke testing the #{target} binary")
      Core.die("unknown release target #{target}") unless TARGET_SPECS.key?(target)

      if target.end_with?("-apple-darwin")
        archs = Shell.capture!("lipo", "-archs", binary).split
        Core.die("#{target}: architectures are #{archs.join(' ')}, expected arm64") unless archs == ["arm64"]

        Shell.capture!("codesign", "-v", binary)
        Core.note("#{target}: ad hoc signature verifies")

        minos = Shell.capture!("vtool", "-show-build", binary)[/^\s*minos\s+(\S+)/, 1]
        Core.die("#{target}: minimum macOS is #{minos}, expected #{MACOS_MINIMUM}") unless minos == MACOS_MINIMUM
        Core.note("#{target}: minimum macOS #{minos}")
      end

      line = check_version_output!(target, [binary, "--version"], version, commit)
      Core.note("--version: #{line}")
      check_help_output!(target, [binary, "--help"])
      Core.success("#{target} binary passes its native smoke test")
    end

    def smoke_images_for(target)
      spec = TARGET_SPECS.fetch(target) { Core.die("unknown release target #{target}") }
      return MUSL_SMOKE_IMAGES if spec[:libc] == :musl_static
      return ARMV7_SMOKE_IMAGES if spec[:qemu_cpu]

      SMOKE_IMAGES
    end

    # qemu_cpu runs the binary under qemu-user as that CPU model (QEMU_CPU), for a platform the
    # runner only emulates.
    def smoke_images!(binary:, version:, commit:, images: SMOKE_IMAGES, platform: nil, qemu_cpu: nil)
      RaspiosRootfs.ensure! if images.include?(RaspiosRootfs::IMAGE)
      Core.section("Smoke testing in clean distro images#{" under QEMU as #{qemu_cpu}" if qemu_cpu}")
      mount = "#{File.dirname(File.expand_path(binary))}:/opt/runewarp:ro"
      inside = "/opt/runewarp/#{File.basename(binary)}"
      platform_args = platform.to_s.empty? ? [] : ["--platform", platform]
      qemu_args = qemu_cpu ? ["-e", "QEMU_CPU=#{qemu_cpu}"] : []

      images.each do |image|
        docker = ["docker", "run", "--rm", *platform_args, *qemu_args, "-v", mount, image, inside]
        check_version_output!(image, [*docker, "--version"], version, commit)
        check_help_output!(image, [*docker, "--help"])
        Core.note("#{image}: --version and --help pass")
      end
      Core.success("binary runs in #{images.length} clean distro images")
    end

    # Installs, checks and removes both packages in clean distro images. The release source's
    # contract decides whether each systemd unit must be installed with its exact bytes, as a
    # root-owned 0644 file, or must be absent; every unit must be gone after removal.
    def smoke_packages!(dir:, target:, version:, commit:, repo_root:, platform: nil, deb_images: DEB_SMOKE_IMAGES, rpm_images: RPM_SMOKE_IMAGES)
      Core.section("Install-testing #{target} packages in clean distro images")
      Core.die("unknown Linux package target #{target}") unless PACKAGE_TARGETS.key?(target)
      units = ReleaseContract.for_source(repo_root).systemd_units

      deb_file = deb_name(version, target)
      rpm_file = rpm_name(version, target)
      [deb_file, rpm_file].each do |file|
        path = File.join(dir, file)
        Core.die("package #{path} is missing") unless File.file?(path)
      end

      expected = ImageLineage.expected_version_output(version, commit)
      mount = "#{File.expand_path(dir)}:/opt/runewarp:ro"
      docker_base = ["docker", "run", "--rm"]
      docker_base += ["--platform", platform] if platform && !platform.empty?
      docker_base += ["-v", mount]

      deb_script = package_smoke_shell_script(
        install: "DEBIAN_FRONTEND=noninteractive apt-get install -y -qq /opt/runewarp/#{deb_file}",
        remove: "DEBIAN_FRONTEND=noninteractive apt-get remove -y -qq #{BINARY_NAME}",
        list: "dpkg-query -L #{BINARY_NAME}",
        expected_version: expected, units: units
      )
      deb_images.each do |image|
        run_probe(image, [*docker_base, image, "sh", "-eu", "-c", deb_script])
        Core.note("#{image}: #{deb_file} install, --version, --help and uninstall pass")
      end

      rpm_script = package_smoke_shell_script(
        install: "dnf install -y --disablerepo='*' /opt/runewarp/#{rpm_file}",
        remove: "dnf remove -y #{BINARY_NAME}",
        list: "rpm -ql #{BINARY_NAME}",
        expected_version: expected, units: units
      )
      rpm_images.each do |image|
        run_probe(image, [*docker_base, image, "sh", "-eu", "-c", rpm_script])
        Core.note("#{image}: #{rpm_file} install, --version, --help and uninstall pass")
      end

      Core.success("#{target} packages pass install smoke in #{deb_images.length + rpm_images.length} clean distro images")
    end

    def package_smoke_shell_script(install:, remove:, list:, expected_version:, units: {})
      escaped = expected_version.gsub("'", "'\\\\''")
      unit_paths = ReleaseContract::SYSTEMD_UNITS.map { |unit| "#{ReleaseContract::SYSTEMD_UNIT_DIR}/#{unit}" }
      installed_units = if units.empty?
        unit_paths.map { |path| "{ test ! -e #{path} || { printf '%s must not be installed\\n' '#{path}' >&2; exit 1; }; }" }
      else
        units.map do |unit, bytes|
          path = "#{ReleaseContract::SYSTEMD_UNIT_DIR}/#{unit}"
          [
            "test \"$(stat -c '%a %U %G' #{path})\" = '644 root root' || { printf '%s is not a root-owned 0644 file\\n' '#{path}' >&2; exit 1; }",
            "test \"$(sha256sum #{path} | cut -d ' ' -f 1)\" = '#{Digest::SHA256.hexdigest(bytes)}' || { printf '%s differs from the release source\\n' '#{path}' >&2; exit 1; }"
          ]
        end.flatten
      end
      # The package's own file list catches a unit shipped at any other path.
      listed = units.keys.map { |unit| "#{ReleaseContract::SYSTEMD_UNIT_DIR}/#{unit}" }.sort.join(" ")
      listed_units = "test \"$(#{list} | grep '\\.service$' | sort | paste -sd ' ' -)\" = '#{listed}' || { printf 'package lists systemd units other than: %s\\n' '#{listed}' >&2; exit 1; }"
      removed_units = unit_paths.map { |path| "{ test ! -e #{path} || { printf '%s still exists after uninstall\\n' '#{path}' >&2; exit 1; }; }" }
      [
        install,
        *installed_units,
        listed_units,
        "actual=\"$(#{BINARY_NAME} --version)\"",
        "test \"$actual\" = '#{escaped}' || { printf 'expected version %s, got %s\\n' '#{escaped}' \"$actual\" >&2; exit 1; }",
        "help_out=\"$(#{BINARY_NAME} --help)\"",
        "printf '%s\\n' \"$help_out\" | grep -q 'Usage: #{BINARY_NAME}' || { printf 'missing Usage line in --help\\n' >&2; exit 1; }",
        remove,
        "hash -r",
        "test ! -e /usr/bin/#{BINARY_NAME} || { printf '/usr/bin/%s still exists after uninstall\\n' '#{BINARY_NAME}' >&2; exit 1; }",
        "! command -v #{BINARY_NAME} >/dev/null 2>&1 || { printf '%s still on PATH after uninstall\\n' '#{BINARY_NAME}' >&2; exit 1; }",
        *removed_units
      ].join(" && ")
    end

    def verify_checksum_manifest!(dir, version)
      Core.section("Verifying checksum manifest")
      manifest_file = manifest_name(version)
      manifest_path = File.join(dir, manifest_file)
      Core.die("manifest #{manifest_file} is missing") unless File.file?(manifest_path)

      entries = {}
      File.readlines(manifest_path, chomp: true).each do |line|
        next if line.empty?

        digest, name = line.split(/\s+/, 2)
        Core.die("malformed line in #{manifest_file}: #{line.inspect}") unless digest&.match?(/\A[0-9a-f]{64}\z/) && name && !name.empty?
        Core.die("duplicate entry for #{name} in #{manifest_file}") if entries.key?(name)

        entries[name] = digest
      end

      expected_names = asset_names(version)
      unless entries.keys.sort == expected_names
        Core.die("#{manifest_file} lists #{entries.keys.sort.join(', ')}, expected #{expected_names.join(', ')}")
      end

      expected_names.each do |name|
        path = File.join(dir, name)
        Core.die("published asset #{name} was not downloaded") unless File.file?(path)

        actual = Digest::SHA256.file(path).hexdigest
        expected = entries.fetch(name)
        Core.die("#{name} SHA-256 #{actual} does not match manifest #{expected}") unless actual == expected
        Core.note("#{name}: matches #{manifest_file}")
      end
      Core.success("checksum manifest #{manifest_file} verified")
    end

    # repo_root is a checkout of the verified release commit; its contract decides which
    # license files every published tarball, and which units the Linux tarballs and packages,
    # must carry. The release generation of the tag decides which assets must be present. Each
    # probe runs on its target's own platform; a target the release predates has nothing to
    # probe.
    def verify_published_packages!(tag:, repo_root:, repository: "runewarp/runewarp", target: nil)
      version = ReleaseMetadata.version_from_tag(tag)
      Core.die("unknown Linux release target #{target}") if target && !(TARGET_SPECS.key?(target) && linux_target?(target))
      contract = ReleaseContract.for_source(repo_root)

      Core.section("Downloading published archives and packages for #{tag} from #{repository}")
      Core.with_temp_dir("verify-published-packages") do |dir|
        Shell.run!(
          "gh", "release", "download", tag,
          "--repo", repository,
          "--pattern", "*.tar.gz",
          "--pattern", "*.deb",
          "--pattern", "*.rpm",
          "--pattern", manifest_name(version),
          "--dir", dir,
          out: $stderr
        )

        verify_checksum_manifest!(dir, version)
        verify_published_archives!(dir, version, contract)

        probe_targets = target ? [target] : linux_targets(version)
        probe_targets.each do |probe_target|
          unless targets(version).include?(probe_target)
            Core.skipped("#{tag} predates #{probe_target}, so there is nothing to probe")
            next
          end

          verify_published_target!(dir: dir, target: probe_target, version: version, repo_root: repo_root)
        end
      end
      Core.success("published archives and packages for #{tag} verified#{target ? " on #{target}" : ''}")
    end

    def verify_published_target!(dir:, target:, version:, repo_root:)
      platform = TARGET_SPECS.fetch(target).fetch(:docker_platform)
      qemu_cpu = TARGET_SPECS.fetch(target)[:qemu_cpu]
      if PACKAGE_TARGETS.key?(target)
        smoke_packages!(dir: dir, target: target, version: version, commit: nil, repo_root: repo_root, platform: platform)
        return
      end

      Core.with_temp_dir("verify-published-#{target}") do |scratch|
        binary = verify_extracted_binary!(File.join(dir, archive_name(version, target)), version, target, scratch)
        smoke_images!(binary: binary, version: version, commit: nil, images: smoke_images_for(target), platform: platform, qemu_cpu: qemu_cpu)
      end
    end

    # Checks only the license files and systemd units of each published tarball, so recovery
    # of a release cut by older automation never depends on the rest of today's tar layout.
    def verify_published_archives!(dir, version, contract)
      Core.section("Verifying license files and systemd units in published archives")
      Core.note("Release contract: #{contract.generation}")
      targets(version).each do |target|
        name = archive_name(version, target)
        root = archive_root(version, target)
        entries = read_tar(Zlib::GzipReader.open(File.join(dir, name)) { |gzip| gzip.read.b }, name)
        licenses = entries.select { |entry| entry[:name].start_with?("#{root}/LICENSE") }
        # Every entry below systemd/ by its path there, so a nested or extra entry fails.
        units = entries.select { |entry| entry[:name].start_with?("#{root}/systemd/") && entry[:name] != "#{root}/systemd/" }
        verify_published_entries!(name, "license files", licenses, "#{root}/", contract.license_files)
        verify_published_entries!(name, "systemd units", units, "#{root}/systemd/", archive_units(contract, target))
      end
    end

    def verify_published_entries!(name, label, entries, dir, expected)
      names = entries.map { |entry| entry[:name].delete_prefix(dir) }.sort
      unless names == expected.keys.sort
        Core.die("#{name}: #{label} #{names.empty? ? 'none' : names.join(', ')}, expected #{expected.empty? ? 'none' : expected.keys.sort.join(', ')}")
      end

      entries.each do |entry|
        Core.die("#{name}: #{entry[:name]} has mode #{format('%04o', entry[:mode])}, expected 0644") unless entry[:mode] == 0o644
        Core.die("#{name}: #{entry[:name]} is not owned by uid and gid 0") unless entry[:uid].zero? && entry[:gid].zero?
        Core.die("#{name}: #{entry[:name].split('/', 2).last} differs from the release source") unless entry[:data] == expected.fetch(entry[:name].delete_prefix(dir))
      end
      Core.note("#{name}: #{expected.empty? ? "no #{label}, as the contract requires" : "#{label} match the release source"}")
    end

    def check_version_output!(label, command, version, commit)
      expected = ImageLineage.expected_version_output(version, commit)
      output = run_probe(label, command).chomp
      Core.die("#{label}: --version printed #{output.inspect}, expected exactly #{expected.inspect}") unless output == expected

      output
    end

    def check_help_output!(label, command)
      output = run_probe(label, command)
      Core.die("#{label}: --help printed no usage") unless output.include?("Usage: runewarp")
    end

    def run_probe(label, command)
      Shell.capture!(*command)
    rescue Error => error
      Core.die("#{label}: #{error.message.delete_prefix('error: ')}")
    end

    # Byte reuse

    # Finds the verified archive bundle an earlier attempt or tag run of this release
    # uploaded, so a rerun reuses those exact bytes instead of rebuilding.
    # Only bundles from this repository's own release.yml push run for the tag and
    # commit count. Expired bytes always fail.
    def resolve_reuse!(repository:, tag:, commit:, workflow_mode:, token:, github_output:)
      Core.section("Resolving release archive bytes")
      name = bundle_name(workflow_mode, tag)
      Core.write_github_output(github_output, "bundle_name", name)

      bundle = workflow_mode == "rehearsal" ? nil : trusted_bundle(repository: repository, name: name, tag: tag, commit: commit, token: token)
      if bundle.nil?
        Core.write_github_output(github_output, "reuse_run_id", "")
        Core.write_github_output(github_output, "reuse_artifact_id", "")
        Core.note("Building fresh archives as #{name}")
        return
      end

      if bundle["expired"]
        Core.die("verified archives #{name} from run #{bundle.dig('workflow_run', 'id')} have expired; the tested bytes are gone, so cut a new release tag")
      end

      Core.write_github_output(github_output, "reuse_run_id", bundle.dig("workflow_run", "id").to_s)
      Core.write_github_output(github_output, "reuse_artifact_id", bundle["id"].to_s)
      Core.note("Reusing #{name} artifact #{bundle['id']} from run #{bundle.dig('workflow_run', 'id')} (#{bundle['digest']})")
    end

    # Decides which bytes the verify job checks. The gate's reuse decision wins; without
    # one, an earlier attempt of this same run may already have uploaded the verified
    # set (a failed-job rerun keeps the gate's old empty decision), and that upload is
    # reused instead of repackaging, because its name can't be uploaded twice.
    def current_bundle!(repository:, run_id:, name:, reuse_run_id:, reuse_artifact_id:, token:, github_output:)
      Core.section("Resolving archives to verify")
      unless reuse_artifact_id.to_s.empty?
        Core.note("Reusing #{name} artifact #{reuse_artifact_id} from run #{reuse_run_id}")
        Core.write_github_output(github_output, "run_id", reuse_run_id)
        Core.write_github_output(github_output, "artifact_id", reuse_artifact_id)
        return
      end

      uri = URI("https://api.github.com/repos/#{repository}/actions/runs/#{run_id}/artifacts?name=#{URI.encode_www_form_component(name)}&per_page=100")
      artifacts = Array(WorkflowHelpers.fetch_json(uri, WorkflowHelpers.github_api_request(uri, token), "artifacts of run #{run_id}")["artifacts"])
      earlier = artifacts.select { |artifact| artifact["name"] == name && !artifact["expired"] }.min_by { |artifact| artifact["id"].to_i }
      if earlier.nil?
        Core.note("Packaging fresh archives as #{name}")
        Core.write_github_output(github_output, "run_id", "")
        Core.write_github_output(github_output, "artifact_id", "")
        return
      end

      Core.note("Reusing #{name} artifact #{earlier['id']} that an earlier attempt of run #{run_id} uploaded")
      Core.write_github_output(github_output, "run_id", run_id)
      Core.write_github_output(github_output, "artifact_id", earlier["id"].to_s)
    end

    def trusted_bundle(repository:, name:, tag:, commit:, token:)
      uri = URI("https://api.github.com/repos/#{repository}/actions/artifacts?name=#{URI.encode_www_form_component(name)}&per_page=100")
      artifacts = Array(WorkflowHelpers.fetch_json(uri, WorkflowHelpers.github_api_request(uri, token), "artifacts named #{name}")["artifacts"])
      trusted = artifacts.select do |artifact|
        next false unless artifact["name"] == name

        run = WorkflowHelpers.workflow_run(repository: repository, run_id: artifact.dig("workflow_run", "id"), token: token)
        run["path"] == RELEASE_WORKFLOW_PATH &&
          run["event"] == "push" &&
          run["head_branch"] == tag &&
          run["head_sha"] == commit &&
          run.dig("repository", "full_name") == repository &&
          run.dig("head_repository", "full_name") == repository
      end
      trusted.min_by { |artifact| artifact["id"].to_i }
    end
  end
end
