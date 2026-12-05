# frozen_string_literal: true

require "digest"
require "fileutils"
require "json"
require "stringio"
require "uri"
require "zlib"

module Runewarp
  # Native release archives: source checks, deterministic packaging, the SHA-256
  # manifest, per-target smoke tests, archive-set verification and byte reuse.
  module ReleaseArchives
    module_function

    TARGETS = %w[aarch64-apple-darwin aarch64-unknown-linux-gnu x86_64-unknown-linux-gnu].freeze
    DOC_FILES = %w[CHANGELOG.md LICENSE README.md].freeze
    BINARY_NAME = "runewarp"
    BINARY_ARTIFACT_PREFIX = "release-binary-"
    GLIBC_FLOOR = "2.31"
    MACOS_MINIMUM = "11.0"
    LINUX_ELF = {
      "x86_64-unknown-linux-gnu" => { machine: "Advanced Micro Devices X86-64", interpreter: "/lib64/ld-linux-x86-64.so.2" },
      "aarch64-unknown-linux-gnu" => { machine: "AArch64", interpreter: "/lib/ld-linux-aarch64.so.1" }
    }.freeze
    ALLOWED_NEEDED = %w[
      libc.so.6 libm.so.6 libgcc_s.so.1 libpthread.so.0 libdl.so.2 librt.so.1
      ld-linux-x86-64.so.2 ld-linux-aarch64.so.1
    ].freeze
    # Clean runtime images at the glibc floor (Debian 11) and on current distros.
    SMOKE_IMAGES = %w[debian:11 debian:13 ubuntu:26.04 rockylinux/rockylinux:9 fedora:latest].freeze
    RELEASE_WORKFLOW_PATH = ".github/workflows/release.yml"

    def archive_name(version, target)
      "runewarp-#{version}-#{target}.tar.gz"
    end

    def manifest_name(version)
      "runewarp-#{version}-sha256sums.txt"
    end

    def release_file_names(version)
      (TARGETS.map { |target| archive_name(version, target) } + [manifest_name(version)]).sort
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

    # Packaging

    # Packages each built binary with the release docs, twice, and fails unless both
    # packagings match byte for byte; then writes the manifest.
    def package!(repo_root:, binaries_dir:, version:, out_dir:)
      Core.section("Packaging release archives")
      binaries = binary_paths(binaries_dir)
      mtime = commit_time(repo_root)
      docs = DOC_FILES.to_h { |name| [name, File.binread(File.join(repo_root, name))] }
      FileUtils.mkdir_p(out_dir)

      TARGETS.each do |target|
        binary = File.binread(binaries.fetch(target))
        archive = archive_bytes(version, target, binary, docs, mtime)
        Core.die("packaging #{target} twice gave different bytes") unless archive == archive_bytes(version, target, binary, docs, mtime)

        File.binwrite(File.join(out_dir, archive_name(version, target)), archive)
        Core.note("#{archive_name(version, target)}: sha256 #{Digest::SHA256.hexdigest(archive)}")
      end

      File.write(File.join(out_dir, manifest_name(version)), manifest(out_dir, version))
      Core.success("packaged #{TARGETS.length} deterministic release archives")
    end

    def binary_paths(binaries_dir)
      entries = Dir.children(binaries_dir).sort
      expected = TARGETS.map { |target| "#{BINARY_ARTIFACT_PREFIX}#{target}" }
      missing = TARGETS.reject { |target| entries.include?("#{BINARY_ARTIFACT_PREFIX}#{target}") }
      extra = entries - expected
      Core.die("missing release binaries for #{missing.join(', ')}") unless missing.empty?
      Core.die("unexpected release binaries: #{extra.join(', ')}") unless extra.empty?

      TARGETS.to_h do |target|
        path = File.join(binaries_dir, "#{BINARY_ARTIFACT_PREFIX}#{target}", BINARY_NAME)
        Core.die("#{path} is missing") unless File.file?(path)

        [target, path]
      end
    end

    def archive_bytes(version, target, binary, docs, mtime)
      gzip(tar_bytes(version, target, binary, docs, mtime), mtime)
    end

    # A ustar stream with sorted entries, uid and gid 0, and every mtime set to the
    # release commit time, so one binary always packages to the same bytes.
    def tar_bytes(version, target, binary, docs, mtime)
      root = "runewarp-#{version}-#{target}"
      entries = [["#{root}/", 0o755, nil]]
      docs.sort.each { |name, data| entries << ["#{root}/#{name}", 0o644, data] }
      entries << ["#{root}/#{BINARY_NAME}", 0o755, binary]

      tar = +"".b
      entries.each do |name, mode, data|
        tar << tar_header(name, mode, data, mtime)
        next if data.nil?

        tar << data.b
        tar << ("\0" * ((512 - (data.bytesize % 512)) % 512))
      end
      tar << ("\0" * 1024)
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
      TARGETS.map { |target| archive_name(version, target) }.sort.map do |name|
        "#{Digest::SHA256.file(File.join(dir, name)).hexdigest}  #{name}\n"
      end.join
    end

    # Verification

    # Checks a complete archive set: exactly the expected files, the manifest, each
    # archive's layout, modes and ownership, byte equality of a fresh repackaging,
    # the extracted executable mode, ELF properties of the Linux binaries and, for
    # run_target, the exact --version output of the extracted binary.
    def verify!(dir:, repo_root:, version:, commit:, run_target: nil)
      Core.section("Verifying release archives")
      present = Dir.children(dir).sort
      expected = release_file_names(version)
      Core.die("missing release files: #{(expected - present).join(', ')}") unless (expected - present).empty?
      Core.die("unexpected release files: #{(present - expected).join(', ')}") unless (present - expected).empty?

      Core.die("#{manifest_name(version)} does not match the archives") unless File.read(File.join(dir, manifest_name(version))) == manifest(dir, version)
      Core.note("#{manifest_name(version)} matches every archive")

      mtime = commit_time(repo_root)
      docs = DOC_FILES.to_h { |name| [name, File.binread(File.join(repo_root, name))] }
      Core.with_temp_dir("release-archives-verify") do |scratch|
        TARGETS.each do |target|
          archive = File.join(dir, archive_name(version, target))
          binary = verify_archive_layout!(archive, version, target, docs, mtime)
          binary_path = verify_extracted_binary!(archive, version, target, scratch)
          Core.die("#{archive_name(version, target)} extracted a different binary") unless File.binread(binary_path) == binary
          verify_elf!(target, binary_path) if LINUX_ELF.key?(target)
          if target == run_target
            line = check_version_output!(target, [binary_path, "--version"], version, commit)
            Core.note("#{target} --version: #{line}")
          end
        end
      end

      Core.success("release archives are verified")
    end

    def verify_archive_layout!(archive, version, target, docs, mtime)
      name = File.basename(archive)
      tar = Zlib::GzipReader.open(archive) { |gzip| gzip.read.b }
      entries = read_tar(tar, name)
      root = "runewarp-#{version}-#{target}"
      expected_names = ["#{root}/", *DOC_FILES.sort.map { |doc| "#{root}/#{doc}" }, "#{root}/#{BINARY_NAME}"]
      Core.die("#{name} holds #{entries.map { |entry| entry[:name] }.join(', ')}, expected #{expected_names.join(', ')}") unless entries.map { |entry| entry[:name] } == expected_names

      entries.each do |entry|
        expected_mode = entry[:name].end_with?("/", "/#{BINARY_NAME}") ? 0o755 : 0o644
        Core.die("#{name}: #{entry[:name]} has mode #{format('%04o', entry[:mode])}, expected #{format('%04o', expected_mode)}") unless entry[:mode] == expected_mode
        Core.die("#{name}: #{entry[:name]} is not owned by uid and gid 0") unless entry[:uid].zero? && entry[:gid].zero?
        Core.die("#{name}: #{entry[:name]} has mtime #{entry[:mtime]}, expected the commit time #{mtime}") unless entry[:mtime] == mtime
      end
      DOC_FILES.each do |doc|
        Core.die("#{name}: #{doc} differs from the release source") unless entries.find { |entry| entry[:name] == "#{root}/#{doc}" }[:data] == docs.fetch(doc)
      end

      binary = entries.last[:data]
      Core.die("#{name} does not match a fresh packaging of its own binary") unless tar == tar_bytes(version, target, binary, docs, mtime)
      Core.note("#{name}: layout, modes and repackaging match")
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
      expected = LINUX_ELF.fetch(target)
      report = Shell.capture!("readelf", "--file-header", "--program-headers", "--dynamic", "--version-info", "--wide", binary_path)

      machine = report[/^\s*Machine:\s*(.+?)\s*$/, 1]
      Core.die("#{target}: ELF machine is #{machine}, expected #{expected[:machine]}") unless machine == expected[:machine]

      interpreter = report[/\[Requesting program interpreter: ([^\]]+)\]/, 1]
      Core.die("#{target}: interpreter is #{interpreter}, expected #{expected[:interpreter]}") unless interpreter == expected[:interpreter]

      needed = report.scan(/\(NEEDED\)\s+Shared library: \[([^\]]+)\]/).flatten
      unexpected = needed - ALLOWED_NEEDED
      Core.die("#{target}: needs unexpected shared libraries: #{unexpected.join(', ')}") unless unexpected.empty?

      highest = report.scan(/\bName: GLIBC_(\d+(?:\.\d+)+)\b/).flatten.max_by { |found| Gem::Version.new(found) }
      Core.die("#{target}: no GLIBC symbol versions found") if highest.nil?
      Core.die("#{target}: requires GLIBC_#{highest}, above the #{GLIBC_FLOOR} floor") if Gem::Version.new(highest) > Gem::Version.new(GLIBC_FLOOR)

      Core.note("#{target}: #{machine}, #{interpreter}, needs #{needed.join(' ')}")
      Core.note("#{target}: highest GLIBC symbol #{highest}")
    end

    # Smoke tests

    def smoke!(target:, binary:, version:, commit:)
      Core.section("Smoke testing the #{target} binary")
      Core.die("unknown release target #{target}") unless TARGETS.include?(target)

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

    def smoke_images!(binary:, version:, commit:, images: SMOKE_IMAGES)
      Core.section("Smoke testing in clean distro images")
      mount = "#{File.dirname(File.expand_path(binary))}:/opt/runewarp:ro"
      inside = "/opt/runewarp/#{File.basename(binary)}"

      images.each do |image|
        docker = ["docker", "run", "--rm", "-v", mount, image, inside]
        check_version_output!(image, [*docker, "--version"], version, commit)
        check_help_output!(image, [*docker, "--help"])
        Core.note("#{image}: --version and --help pass")
      end
      Core.success("binary runs in #{images.length} clean distro images")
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
    # uploaded, so a rerun or dispatch reuses those exact bytes instead of rebuilding.
    # Only bundles from this repository's own release.yml push run for the tag and
    # commit count. A dispatch publish never builds, and expired bytes always fail.
    def resolve_reuse!(repository:, tag:, commit:, workflow_mode:, event_name:, token:, github_output:)
      Core.section("Resolving release archive bytes")
      name = bundle_name(workflow_mode, tag)
      Core.write_github_output(github_output, "bundle_name", name)

      bundle = workflow_mode == "rehearsal" ? nil : trusted_bundle(repository: repository, name: name, tag: tag, commit: commit, token: token)
      if bundle.nil?
        Core.die("no verified archives from the #{tag} tag run are listed; if the tag run never uploaded them, rerun its failed jobs (GitHub allows reruns for 30 days); if they expired and were purged, cut a new release tag") if event_name == "workflow_dispatch" && workflow_mode == "publish"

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
