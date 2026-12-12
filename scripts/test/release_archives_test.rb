# frozen_string_literal: true

require_relative "support/test_helper"
require_relative "../lib/runewarp"
require "digest"
require "json"
require "zlib"

class ReleaseArchivesTest < Minitest::Test
  VERSION = "0.3.0"
  TARGETS = %w[aarch64-apple-darwin aarch64-unknown-linux-gnu x86_64-unknown-linux-gnu].freeze
  COMMIT_TIME = 1_764_892_800
  UNITS = %w[runewarp-endpoint.service runewarp-relay.service].freeze
  LINUX_INTERPRETERS = {
    "x86_64-unknown-linux-gnu" => "/lib64/ld-linux-x86-64.so.2",
    "aarch64-unknown-linux-gnu" => "/lib/ld-linux-aarch64.so.1"
  }.freeze
  LINUX_MACHINES = {
    "x86_64-unknown-linux-gnu" => "Advanced Micro Devices X86-64",
    "aarch64-unknown-linux-gnu" => "AArch64"
  }.freeze

  def setup
    @temp_dir = Dir.mktmpdir("release-archives-test")
    @source = File.join(@temp_dir, "source")
    @bin_dir = File.join(@temp_dir, "bin")
    FileUtils.mkdir_p([@source, @bin_dir])
    write_source(VERSION)
    @commit = git_commit_all!
    install_fake_tools
  end

  def teardown
    FileUtils.rm_rf(@temp_dir)
  end

  def write_source(version)
    File.write(File.join(@source, "Cargo.toml"), <<~TOML)
      [package]
      name = "runewarp"
      version = "#{version}"
      description = "Runewarp test description."
    TOML
    File.write(File.join(@source, "Cargo.lock"), "# lockfile for #{version}\n")
    write_licenses(version)
    File.write(File.join(@source, "README.md"), "# Runewarp — ingress\n")
    File.write(File.join(@source, "CHANGELOG.md"), "# Changelog\n")
    FileUtils.mkdir_p(File.join(@source, "packaging"))
    nfpm = File.read(File.join(REPO_ROOT, "packaging", "nfpm.yaml"))
    nfpm = nfpm.sub(/^license: .*$/, "license: Apache-2.0") if version.start_with?("0.3.")
    File.write(File.join(@source, "packaging", "nfpm.yaml"), nfpm)
    FileUtils.mkdir_p(File.join(@source, "packaging", "systemd"))
    UNITS.each { |unit| File.write(File.join(@source, "packaging", "systemd", unit), unit_text(unit)) }
  end

  # One LICENSE before 0.4.0, then both license files.
  def write_licenses(version)
    FileUtils.rm_f(Dir.glob(File.join(@source, "LICENSE*")))
    licenses = version.start_with?("0.3.") ? { "LICENSE" => "Apache-2.0 License\n" } : { "LICENSE-APACHE" => "Apache-2.0 License\n", "LICENSE-MIT" => "MIT License\n" }
    licenses.each { |name, text| File.write(File.join(@source, name), text) }
  end

  def unit_text(unit)
    "[Unit]\nDescription=#{unit} from the release source\n"
  end

  def git_commit_all!
    env = {
      "GIT_AUTHOR_NAME" => "Test", "GIT_AUTHOR_EMAIL" => "test@example.com",
      "GIT_COMMITTER_NAME" => "Test", "GIT_COMMITTER_EMAIL" => "test@example.com",
      "GIT_AUTHOR_DATE" => "@#{COMMIT_TIME} +0000", "GIT_COMMITTER_DATE" => "@#{COMMIT_TIME} +0000"
    }
    run_command("git", "init", "-q", chdir: @source) unless File.directory?(File.join(@source, ".git"))
    run_command("git", "add", "-A", chdir: @source)
    run_command("git", "-c", "commit.gpgsign=false", "commit", "-q", "-m", "release", env: env, chdir: @source)
    run_command("git", "rev-parse", "HEAD", chdir: @source).stdout.strip
  end

  # Fake binaries and platform tools. Each fake binary prints the version line from
  # its own file, so a test can plant a wrong one; fake readelf answers from env vars.
  def install_fake_tools
    write_executable(File.join(@bin_dir, "readelf"), <<~'RUBY')
      #!/usr/bin/env ruby
      path = ARGV.last
      target = File.binread(path)[/TARGET=(\S+)/n, 1]
      default_machine = { "x86_64" => "Advanced Micro Devices X86-64", "aarch64" => "AArch64", "armv7" => "ARM" }.fetch(target.split("-").first)
      machine = ENV.fetch("FAKE_MACHINE_#{target.tr('-', '_')}", default_machine)
      puts "ELF Header:"
      puts "  Class:                             #{target.start_with?('armv7') ? 'ELF32' : 'ELF64'}"
      puts "  Machine:                           #{machine}"
      # armv7: hard-float EABI flags, and the ARM build attributes only when asked for them.
      if target.start_with?("armv7")
        puts "  Flags:                             #{ENV.fetch('FAKE_ARM_FLAGS', '0x5000400, Version5 EABI, hard-float ABI')}"
        puts "      [Requesting program interpreter: /lib/ld-linux-armhf.so.3]"
        %w[libgcc_s.so.1 libpthread.so.0 libm.so.6 libdl.so.2 libc.so.6 ld-linux-armhf.so.3].each { |lib| puts " 0x00000001 (NEEDED)                     Shared library: [#{lib}]" }
        puts "  0x0010:   Name: GLIBC_2.4  Flags: none  Version: 2"
        puts "  0x0020:   Name: GLIBC_#{ENV.fetch('FAKE_ARMV7_GLIBC', '2.31')}  Flags: none  Version: 3"
        if ARGV.include?("--arch-specific")
          puts "Attribute Section: aeabi"
          puts "File Attributes"
          puts "  Tag_CPU_name: \"7-A\""
          cpu_arch = ENV.fetch("FAKE_ARM_CPU_ARCH", "v7")
          puts "  Tag_CPU_arch: #{cpu_arch}" unless cpu_arch.empty?
          puts "  Tag_CPU_arch_profile: Application"
          puts "  Tag_ABI_VFP_args: VFP registers"
        end
        exit 0
      end
      puts "  Flags:                             0x0"
      # A static musl binary has no interpreter, no DT_NEEDED and no GLIBC versions by default.
      if target.end_with?("-musl")
        puts "      [Requesting program interpreter: #{ENV['FAKE_MUSL_INTERPRETER']}]" if ENV["FAKE_MUSL_INTERPRETER"]
        ENV.fetch("FAKE_MUSL_NEEDED", "").split.each { |lib| puts " 0x0000000000000001 (NEEDED)             Shared library: [#{lib}]" }
        exit 0
      end
      interpreter = ENV.fetch("FAKE_INTERPRETER", target.start_with?("x86_64") ? "/lib64/ld-linux-x86-64.so.2" : "/lib/ld-linux-aarch64.so.1")
      glibc = ENV.fetch("FAKE_GLIBC", "2.31")
      needed = ENV.fetch("FAKE_NEEDED", "libgcc_s.so.1 libpthread.so.0 libm.so.6 libdl.so.2 libc.so.6").split
      puts "      [Requesting program interpreter: #{interpreter}]"
      needed.each { |lib| puts " 0x0000000000000001 (NEEDED)             Shared library: [#{lib}]" }
      puts "Version needs section '.gnu.version_r' contains 2 entries:"
      puts "  0x0010:   Name: GLIBC_2.2.5  Flags: none  Version: 3"
      puts "  0x0020:   Name: GLIBC_2.17  Flags: none  Version: 4"
      puts "  0x0030:   Name: #{glibc.start_with?('GLIBC') ? glibc : "GLIBC_#{glibc}"}  Flags: none  Version: 5"
      puts "  0x0040:   Name: GCC_3.0  Flags: none  Version: 6"
    RUBY
    write_executable(File.join(@bin_dir, "codesign"), "#!/bin/sh\nexit ${FAKE_CODESIGN_STATUS:-0}\n")
    write_executable(File.join(@bin_dir, "vtool"), "#!/bin/sh\nprintf 'Load command 9\\n      cmd LC_BUILD_VERSION\\n platform MACOS\\n    minos %s\\n      sdk 26.0\\n' \"${FAKE_MINOS:-11.0}\"\n")
    write_executable(File.join(@bin_dir, "lipo"), "#!/bin/sh\necho \"${FAKE_ARCHS:-arm64}\"\n")
    write_executable(File.join(@bin_dir, "docker"), <<~'RUBY')
      #!/usr/bin/env ruby
      File.open(ENV.fetch("FAKE_DOCKER_LOG"), "a") { |log| log.puts(ARGV.join(" ")) } if ENV["FAKE_DOCKER_LOG"]
      # docker run --rm [-v HOST:/opt/runewarp:ro] [--platform P] IMAGE ...
      v_index = ARGV.index("-v")
      host_dir = v_index ? ARGV[v_index + 1].split(":").first : nil
      # The Raspberry Pi OS import: inspect, the extractor streaming a root filesystem, import.
      exit(ENV.fetch("FAKE_DOCKER_IMAGES", "").split.include?(ARGV.last) ? 0 : 1) if ARGV[0..1] == %w[image inspect]
      exit 0 if ARGV[0..1] == %w[image rm]
      if ARGV[0] == "import"
        exit($stdin.read == "rootfs tar" ? 0 : 1)
      end
      if ARGV.include?("-euc")
        print "rootfs tar" unless ENV["FAKE_ROOTFS_FAIL"]
        exit(ENV["FAKE_ROOTFS_FAIL"] ? 1 : 0)
      end
      if ARGV.include?("sh") && ARGV.include?("-c")
        image = ARGV[ARGV.index("sh") - 1]
        exit 1 if image == ENV["FAKE_DOCKER_FAIL_IMAGE"]
        if ENV["FAKE_DOCKER_EXEC_SMOKE_SH"] == "1"
          script = ARGV[ARGV.index("-c") + 1]
          exec("sh", "-eu", "-c", script)
        end
        exit 0
      end
      exit 1 if ARGV[-3] == ENV["FAKE_DOCKER_FAIL_IMAGE"]
      exec(File.join(host_dir, File.basename(ARGV[-2])), ARGV[-1])
    RUBY
    install_fake_package_tools
  end

  def install_fake_package_tools
    write_executable(File.join(@bin_dir, "nfpm"), <<~'RUBY')
      #!/usr/bin/env ruby
      require "base64"
      require "json"
      require "yaml"

      abort("expected nfpm package") unless ARGV[0] == "package"
      option = ->(flag) { ARGV[ARGV.index(flag) + 1] }
      config = YAML.safe_load(File.read(option.("--config")))
      packager = option.("--packager")
      target = option.("--target")

      if ENV["FAKE_NFPM_LOG"]
        File.open(ENV["FAKE_NFPM_LOG"], "a") do |log|
          log.puts(JSON.generate("packager" => packager, "target" => target, "sources" => Array(config["contents"]).map { |c| c["src"] }))
        end
      end

      if ENV["FAKE_NFPM_NONDETERMINISTIC"] == "1"
        config = config.merge("_nonce" => target)
      end

      files = Array(config["contents"]).map do |entry|
        info = entry.fetch("file_info", {})
        mode = info.fetch("mode", 0o644)
        mode = mode.is_a?(String) ? mode.to_i(8) : mode.to_i
        {
          "dst" => entry.fetch("dst"),
          "mode" => mode,
          "owner" => info.fetch("owner", "root"),
          "group" => info.fetch("group", "root"),
          "type" => entry["type"] || "file",
          "bytes" => Base64.strict_encode64(File.binread(entry.fetch("src")))
        }
      end.sort_by { |entry| entry["dst"] }

      rpm_arch = { "amd64" => "x86_64", "arm64" => "aarch64" }.fetch(config["arch"], config["arch"])
      payload = {
        "packager" => packager,
        "name" => config["name"],
        "version" => config["version"],
        "release" => config["release"],
        "arch" => packager == "rpm" ? rpm_arch : config["arch"],
        "section" => config["section"],
        "priority" => config["priority"],
        "maintainer" => config["maintainer"],
        "homepage" => config["homepage"],
        "license" => config["license"],
        "description" => config["description"],
        "mtime" => config["mtime"],
        "depends" => Array(config["depends"]),
        "deb" => config["deb"] || {},
        "rpm" => config["rpm"] || {},
        "control_files" => %w[control md5sums],
        "scripts" => "",
        "triggers" => "",
        "filetriggers" => "",
        "files" => files
      }
      payload["_nonce"] = config["_nonce"] if config.key?("_nonce")
      File.write(target, JSON.generate(payload))
    RUBY

    write_executable(File.join(@bin_dir, "dpkg-deb"), <<~'RUBY')
      #!/usr/bin/env ruby
      require "base64"
      require "fileutils"
      require "json"

      mode = ARGV.shift
      pkg = JSON.parse(File.read(ARGV.shift))
      case mode
      when "-f"
        fields = ARGV
        deb_fields = pkg.dig("deb", "fields") || {}
        values = {
          "Package" => pkg["name"],
          "Version" => pkg["release"] ? "#{pkg['version']}-#{pkg['release']}" : pkg["version"],
          "Architecture" => pkg["arch"],
          "Maintainer" => pkg["maintainer"],
          "Homepage" => pkg["homepage"],
          "Section" => pkg["section"],
          "License" => deb_fields["License"],
          "Depends" => Array(pkg["depends"]).join(", "),
          "Description" => pkg["description"]
        }
        if fields.length == 1
          puts values[fields.first].to_s
        else
          fields.each { |field| puts "#{field}: #{values[field]}" unless values[field].nil? || values[field].empty? }
        end
      when "-e"
        dest = ARGV.shift
        FileUtils.mkdir_p(dest)
        Array(pkg["control_files"]).each { |name| File.write(File.join(dest, name), name) }
      when "-c"
        dirs = {}
        pkg["files"].each do |entry|
          parts = entry["dst"].delete_prefix("/").split("/")
          (0...(parts.length - 1)).each do |idx|
            dir = "./#{parts[0..idx].join('/')}/"
            dirs[dir] = true
          end
        end
        dirs.keys.sort.each { |dir| puts "drwxr-xr-x root/root 0 2026-12-05 00:00 #{dir}" }
        pkg["files"].each do |entry|
          perm = entry["mode"] == 0o755 ? "-rwxr-xr-x" : "-rw-r--r--"
          puts "#{perm} #{entry['owner']}/#{entry['group']} #{Base64.strict_decode64(entry['bytes']).bytesize} 2026-12-05 00:00 .#{entry['dst']}"
        end
      when "-x"
        dest = ARGV.shift
        pkg["files"].each do |entry|
          path = File.join(dest, entry["dst"].delete_prefix("/"))
          FileUtils.mkdir_p(File.dirname(path))
          File.binwrite(path, Base64.strict_decode64(entry["bytes"]))
          File.chmod(entry["mode"], path)
        end
      else
        abort("unexpected dpkg-deb mode: #{mode}")
      end
    RUBY

    write_executable(File.join(@bin_dir, "rpm"), <<~'RUBY')
      #!/usr/bin/env ruby
      require "json"

      abort("expected rpm -qp") unless ARGV[0] == "-qp"
      pkg = JSON.parse(File.read(ARGV.last))
      if ARGV.include?("--requires")
        puts "rpmlib(CompressedFileNames) <= 3.0.4-1"
        Array(pkg["depends"]).each { |dep| puts dep }
      elsif ARGV.include?("--scripts")
        print pkg["scripts"].to_s
      elsif ARGV.include?("--triggers")
        print pkg["triggers"].to_s
      elsif ARGV.include?("--filetriggers")
        print pkg["filetriggers"].to_s
      elsif ARGV.include?("--qf")
        fmt = ARGV[ARGV.index("--qf") + 1]
        if fmt.include?("%{FILENAMES}")
          flag_map = { "doc" => "d", "license" => "l", "config" => "c", "file" => "" }
          pkg["files"].each do |entry|
            flags = entry["flags"] || flag_map.fetch(entry["type"], "")
            puts "#{entry['dst']}\t#{entry['owner']}\t#{entry['group']}\t#{format('10%04o', entry['mode'])}\t#{flags}"
          end
        else
          rpm = pkg["rpm"] || {}
          values = {
            "NAME" => pkg["name"],
            "VERSION" => pkg["version"],
            "RELEASE" => pkg["release"],
            "ARCH" => pkg["arch"],
            "PACKAGER" => rpm["packager"] || pkg["maintainer"],
            "URL" => pkg["homepage"],
            "LICENSE" => pkg["license"],
            "GROUP" => rpm["group"],
            "SUMMARY" => rpm["summary"] || pkg["description"],
            "DESCRIPTION" => pkg["description"],
            "BUILDHOST" => rpm["buildhost"]
          }
          puts fmt.gsub(/%\{([A-Z]+)\}/) { values.fetch(Regexp.last_match(1)).to_s }
        end
      else
        abort("unexpected rpm args: #{ARGV.join(' ')}")
      end
    RUBY

    write_executable(File.join(@bin_dir, "rpm2cpio"), <<~'RUBY')
      #!/usr/bin/env ruby
      $stdout.binmode
      $stdout.write(File.binread(ARGV.fetch(0)))
    RUBY

    write_executable(File.join(@bin_dir, "cpio"), <<~'RUBY')
      #!/usr/bin/env ruby
      require "base64"
      require "fileutils"
      require "json"

      pkg = JSON.parse($stdin.read)
      pkg["files"].each do |entry|
        path = File.join(Dir.pwd, entry["dst"].delete_prefix("/"))
        FileUtils.mkdir_p(File.dirname(path))
        File.binwrite(path, Base64.strict_decode64(entry["bytes"]))
        File.chmod(entry["mode"], path)
      end
    RUBY
  end

  def write_executable(path, content)
    File.write(path, content)
    File.chmod(0o755, path)
  end

  def fake_binary(target, version_line: "runewarp #{VERSION}")
    "#!/bin/sh\n# TARGET=#{target}\n# non-ASCII bytes, like a real binary: é\xFF\ncase \"$1\" in\n  --version) echo '#{version_line}' ;;\n  --help) echo 'Usage: runewarp <COMMAND>' ;;\n  *) exit 2 ;;\nesac\n"
  end

  def write_binaries(dir, targets = TARGETS, **options)
    targets.each do |target|
      path = File.join(dir, "release-binary-#{target}", "runewarp")
      FileUtils.mkdir_p(File.dirname(path))
      File.write(path, fake_binary(target, **options))
      File.chmod(0o644, path)
    end
    dir
  end

  def release_archives(*args, env: {})
    run_command(
      ruby_script("scripts", "release-archives"),
      *args,
      env: { "PATH" => "#{@bin_dir}:#{ENV.fetch('PATH')}" }.merge(env)
    )
  end

  def package!(out_dir, binaries: write_binaries(File.join(@temp_dir, "binaries")))
    result = release_archives("package", "--repo-root", @source, "--binaries", binaries, "--version", VERSION, "--out", out_dir)
    assert(result.success?, result.stderr)
    out_dir
  end

  def verify(dir, *extra, env: {})
    release_archives("verify", "--dir", dir, "--repo-root", @source, "--version", VERSION, "--commit", @commit, *extra, env: env)
  end

  def archive_name(target, version: VERSION)
    "runewarp-#{version}-#{target}.tar.gz"
  end

  def package_names(version: VERSION)
    pkg_v = version.sub(/-dev\z/, "~dev")
    [
      "runewarp_#{pkg_v}_amd64.deb",
      "runewarp_#{pkg_v}_arm64.deb",
      "runewarp-#{pkg_v}-1.x86_64.rpm",
      "runewarp-#{pkg_v}-1.aarch64.rpm"
    ]
  end

  def asset_names(version: VERSION)
    (TARGETS.map { |target| archive_name(target, version: version) } + package_names(version: version)).sort
  end

  def release_file_names(version: VERSION)
    (asset_names(version: version) + ["runewarp-#{version}-sha256sums.txt"]).sort
  end

  def tar_entries(archive_path)
    tar = Zlib::GzipReader.open(archive_path, &:read)
    entries = []
    offset = 0
    while offset + 512 <= tar.bytesize
      header = tar.byteslice(offset, 512)
      break if header.bytes.all?(&:zero?)

      name = header.byteslice(0, 100).delete("\0")
      size = header.byteslice(124, 12).to_i(8)
      entries << {
        name: name,
        mode: header.byteslice(100, 8).to_i(8),
        uid: header.byteslice(108, 8).to_i(8),
        gid: header.byteslice(116, 8).to_i(8),
        mtime: header.byteslice(136, 12).to_i(8),
        type: header.byteslice(156, 1),
        data: tar.byteslice(offset + 512, size)
      }
      offset += 512 + (((size + 511) / 512) * 512)
    end
    entries
  end

  def test_describe_source_writes_the_commit_version_and_lockfile_hash
    output = File.join(@temp_dir, "github-output")
    result = release_archives("describe-source", "--repo-root", @source, env: { "GITHUB_OUTPUT" => output })

    assert(result.success?, result.stderr)
    assert_file_has_line(output, "release_commit=#{@commit}")
    assert_file_has_line(output, "release_version=#{VERSION}")
    assert_file_has_line(output, "cargo_lock_sha256=#{Digest::SHA256.file(File.join(@source, 'Cargo.lock')).hexdigest}")
  end

  def check_source(commit: @commit, version: VERSION, lock: Digest::SHA256.file(File.join(@source, "Cargo.lock")).hexdigest)
    release_archives("check-source", "--repo-root", @source, "--commit", commit, "--version", version, "--cargo-lock-sha256", lock)
  end

  def test_check_source_accepts_the_gated_commit_version_and_lockfile
    result = check_source

    assert(result.success?, result.stderr)
    assert_includes(result.stderr, "done: release source matches the gate")
  end

  def test_check_source_rejects_another_commit
    result = check_source(commit: "f" * 40)

    refute(result.success?)
    assert_includes(result.stderr, "release source is at #{@commit}, expected #{'f' * 40}")
  end

  def test_check_source_requires_a_full_commit_sha
    result = check_source(commit: @commit[0, 12])

    refute(result.success?)
    assert_includes(result.stderr, "must be a full 40-character commit SHA")
  end

  def test_check_source_rejects_another_cargo_version
    result = check_source(version: "0.3.1")

    refute(result.success?)
    assert_includes(result.stderr, "Cargo version is #{VERSION}, expected 0.3.1")
  end

  def test_check_source_rejects_another_lockfile
    result = check_source(lock: "0" * 64)

    refute(result.success?)
    assert_includes(result.stderr, "Cargo.lock SHA-256 is")
  end

  def test_package_writes_archives_packages_and_a_sha256sum_manifest
    out = package!(File.join(@temp_dir, "dist"))

    expected = release_file_names
    assert_equal(8, expected.length)
    assert_equal(expected, Dir.children(out).sort)
    manifest = File.read(File.join(out, "runewarp-#{VERSION}-sha256sums.txt"))
    expected_manifest = asset_names.map { |name| "#{Digest::SHA256.file(File.join(out, name)).hexdigest}  #{name}\n" }.join
    assert_equal(expected_manifest, manifest)

    if Runewarp::Core.command_available?("sha256sum")
      check = run_command("sha256sum", "-c", "runewarp-#{VERSION}-sha256sums.txt", chdir: out)
      assert(check.success?, check.stderr)
    end
  end

  def test_package_is_deterministic_across_independently_staged_inputs
    nfpm_log = File.join(@temp_dir, "nfpm.log")
    binaries = write_binaries(File.join(@temp_dir, "binaries"))
    first = File.join(@temp_dir, "first")
    result1 = release_archives("package", "--repo-root", @source, "--binaries", binaries, "--version", VERSION, "--out", first, env: { "FAKE_NFPM_LOG" => nfpm_log })
    assert(result1.success?, result1.stderr)

    # Every package must be built twice from distinct staged input paths.
    invocations = File.readlines(nfpm_log, chomp: true).map { |line| JSON.parse(line) }
    assert_equal(8, invocations.length, "expected 4 packages x 2 builds = 8 nFPM invocations")
    invocations.each_slice(2) do |first_build, second_build|
      assert_equal(first_build["packager"], second_build["packager"])
      refute_equal(first_build["sources"], second_build["sources"], "the two builds must use independently staged input paths")
    end

    Dir.glob(File.join(binaries, "**", "*")).each { |path| File.utime(Time.now, Time.now, path) }
    File.chmod(0o700, *Dir.glob(File.join(binaries, "*", "runewarp")))
    second = package!(File.join(@temp_dir, "second"), binaries: binaries)

    Dir.children(first).each do |name|
      assert_equal(File.binread(File.join(first, name)), File.binread(File.join(second, name)), "#{name} differs between packagings")
    end
  end

  def test_package_fails_when_two_package_builds_differ
    binaries = write_binaries(File.join(@temp_dir, "binaries"))
    result = release_archives("package", "--repo-root", @source, "--binaries", binaries, "--version", VERSION, "--out", File.join(@temp_dir, "nondet"), env: { "FAKE_NFPM_NONDETERMINISTIC" => "1" })

    refute(result.success?)
    assert_includes(result.stderr, "packaging")
    assert_includes(result.stderr, "gave different bytes")
  end

  def test_linux_archive_holds_the_binary_docs_and_systemd_units_in_one_versioned_directory
    out = package!(File.join(@temp_dir, "dist"))
    target = "x86_64-unknown-linux-gnu"
    root = "runewarp-#{VERSION}-#{target}"
    entries = tar_entries(File.join(out, archive_name(target)))

    assert_equal(
      ["#{root}/", "#{root}/CHANGELOG.md", "#{root}/LICENSE", "#{root}/README.md", "#{root}/runewarp",
       "#{root}/systemd/", "#{root}/systemd/runewarp-endpoint.service", "#{root}/systemd/runewarp-relay.service"],
      entries.map { |entry| entry[:name] }
    )
    assert_equal([0o755, 0o644, 0o644, 0o644, 0o755, 0o755, 0o644, 0o644], entries.map { |entry| entry[:mode] })
    assert(entries.all? { |entry| entry[:uid].zero? && entry[:gid].zero? && entry[:mtime] == COMMIT_TIME })
    assert_equal("Apache-2.0 License\n", entries.find { |entry| entry[:name].end_with?("/LICENSE") }[:data])
    assert_equal(fake_binary(target), entries.find { |entry| entry[:name] == "#{root}/runewarp" }[:data])
    UNITS.each do |unit|
      assert_equal(unit_text(unit), entries.find { |entry| entry[:name] == "#{root}/systemd/#{unit}" }[:data])
    end
  end

  def test_macos_archive_holds_no_systemd_units
    out = package!(File.join(@temp_dir, "dist"))
    target = "aarch64-apple-darwin"
    root = "runewarp-#{VERSION}-#{target}"

    assert_equal(
      ["#{root}/", "#{root}/CHANGELOG.md", "#{root}/LICENSE", "#{root}/README.md", "#{root}/runewarp"],
      tar_entries(File.join(out, archive_name(target))).map { |entry| entry[:name] }
    )
  end

  # A release source from before the units existed keeps the unit-less layout, so newer
  # automation can still package, verify and recover older releases.
  def test_a_unit_less_release_source_packages_and_verifies_the_unit_less_contract
    FileUtils.rm_rf(File.join(@source, "packaging", "systemd"))
    @commit = git_commit_all!
    out = package!(File.join(@temp_dir, "dist"))
    root = "runewarp-#{VERSION}-x86_64-unknown-linux-gnu"

    assert_equal(
      ["#{root}/", "#{root}/CHANGELOG.md", "#{root}/LICENSE", "#{root}/README.md", "#{root}/runewarp"],
      tar_entries(File.join(out, archive_name("x86_64-unknown-linux-gnu"))).map { |entry| entry[:name] }
    )
    deb = JSON.parse(File.read(File.join(out, "runewarp_#{VERSION}_amd64.deb")))
    refute(deb["files"].any? { |file| file["dst"].include?("systemd") })
    result = verify(out)
    assert(result.success?, result.stderr)
  end

  def test_a_release_source_with_an_unknown_unit_fails_to_package
    File.write(File.join(@source, "packaging", "systemd", "runewarp@.service"), "[Unit]\n")
    @commit = git_commit_all!
    result = release_archives("package", "--repo-root", @source, "--binaries", write_binaries(File.join(@temp_dir, "binaries")), "--version", VERSION, "--out", File.join(@temp_dir, "dist"))

    refute(result.success?)
    assert_includes(result.stderr, "packaging/systemd holds unexpected runewarp@.service")
  end

  def package_file(out, name, path)
    require "base64"
    file = JSON.parse(File.read(File.join(out, name)))["files"].find { |entry| entry["dst"] == path }
    file&.merge("bytes" => Base64.strict_decode64(file["bytes"]))
  end

  def test_a_dual_licensed_release_ships_both_license_files_in_every_archive_and_package
    out = File.join(@temp_dir, "v040-dist")
    result, commit = package_v040_release!(out)
    assert(result.success?, result.stderr)

    V040_TARGETS.each do |target|
      root = "runewarp-#{V040}-#{target}"
      licenses = tar_entries(File.join(out, "#{root}.tar.gz")).select { |entry| entry[:name].include?("LICENSE") }
      assert_equal(
        [["#{root}/LICENSE-APACHE", 0o644, "Apache-2.0 License\n"], ["#{root}/LICENSE-MIT", 0o644, "MIT License\n"]],
        licenses.map { |entry| entry.values_at(:name, :mode, :data) }
      )
    end

    rpm = JSON.parse(File.read(File.join(out, "runewarp-#{V040}-1.x86_64.rpm")))
    assert_equal("MIT OR Apache-2.0", rpm["license"])
    assert_equal(
      [["/usr/share/licenses/runewarp/LICENSE-APACHE", "license"], ["/usr/share/licenses/runewarp/LICENSE-MIT", "license"]],
      rpm["files"].select { |file| file["dst"].include?("licenses") }.map { |file| file.values_at("dst", "type") }
    )
    assert_equal("MIT License\n", package_file(out, "runewarp-#{V040}-1.x86_64.rpm", "/usr/share/licenses/runewarp/LICENSE-MIT")["bytes"])

    deb = JSON.parse(File.read(File.join(out, "runewarp_#{V040}_amd64.deb")))
    assert_equal("MIT OR Apache-2.0", deb.dig("deb", "fields", "License"))
    refute(deb["files"].any? { |file| file["dst"].include?("LICENSE") })
    assert_equal(<<~TEXT, package_file(out, "runewarp_#{V040}_amd64.deb", "/usr/share/doc/runewarp/copyright")["bytes"])
      Runewarp is licensed under either of the Apache License, Version 2.0 or the MIT license, at your option. Both texts follow.

      Apache-2.0 License

      MIT License
    TEXT

    verified = verify_v040(out, commit)
    assert(verified.success?, verified.stderr)
    assert_includes(verified.stderr, "Release contract: dual_license")
  end

  def test_an_older_release_ships_its_one_license
    out = package!(File.join(@temp_dir, "dist"))

    assert_equal("Apache-2.0", JSON.parse(File.read(File.join(out, "runewarp-#{VERSION}-1.x86_64.rpm")))["license"])
    assert_equal("Apache-2.0 License\n", package_file(out, "runewarp_#{VERSION}_amd64.deb", "/usr/share/doc/runewarp/copyright")["bytes"])
    license = package_file(out, "runewarp-#{VERSION}-1.x86_64.rpm", "/usr/share/licenses/runewarp/LICENSE")
    assert_equal(["license", "Apache-2.0 License\n"], license.values_at("type", "bytes"))
  end

  def test_verify_rejects_a_dual_licensed_package_with_a_changed_license
    require "base64"
    {
      "runewarp_#{V040}_amd64.deb" => "usr/share/doc/runewarp/copyright",
      "runewarp-#{V040}-1.x86_64.rpm" => "usr/share/licenses/runewarp/LICENSE-MIT"
    }.each do |name, path|
      out = File.join(@temp_dir, "dist-#{name}")
      _, commit = package_v040_release!(out)
      mutate_package(out, name, version: V040) do |data|
        data["files"].find { |file| file["dst"] == "/#{path}" }["bytes"] = Base64.strict_encode64("Apache-2.0 License\n")
      end

      result = verify_v040(out, commit)
      refute(result.success?)
      assert_includes(result.stderr, "#{name}: #{path} differs from the release source")
    end
  end

  def test_executable_mode_survives_extraction
    out = package!(File.join(@temp_dir, "dist"))
    extract = File.join(@temp_dir, "extract")
    FileUtils.mkdir_p(extract)
    target = "aarch64-apple-darwin"

    result = run_command("tar", "-xzf", File.join(out, archive_name(target)), "-C", extract)
    assert(result.success?, result.stderr)
    binary = File.join(extract, "runewarp-#{VERSION}-#{target}", "runewarp")
    assert_equal(0o755, File.stat(binary).mode & 0o777)
  end

  def test_package_rejects_a_missing_target
    binaries = write_binaries(File.join(@temp_dir, "binaries"), TARGETS.first(2))
    result = release_archives("package", "--repo-root", @source, "--binaries", binaries, "--version", VERSION, "--out", File.join(@temp_dir, "dist"))

    refute(result.success?)
    assert_includes(result.stderr, "missing release binaries for x86_64-unknown-linux-gnu")
  end

  def test_package_rejects_an_extra_target
    binaries = write_binaries(File.join(@temp_dir, "binaries"), TARGETS + ["x86_64-apple-darwin"])
    result = release_archives("package", "--repo-root", @source, "--binaries", binaries, "--version", VERSION, "--out", File.join(@temp_dir, "dist"))

    refute(result.success?)
    assert_includes(result.stderr, "unexpected release binaries: release-binary-x86_64-apple-darwin")
  end

  V040 = "0.4.0"
  MUSL_TARGETS = %w[aarch64-unknown-linux-musl x86_64-unknown-linux-musl].freeze
  ARMV7 = "armv7-unknown-linux-gnueabihf"
  V040_TARGETS = (TARGETS + MUSL_TARGETS + [ARMV7]).freeze

  # Moves the release source to 0.4.0, the first version of the musl and armv7 generation, and
  # packages its six binaries, returning the output directory and the new commit.
  def package_v040_release!(out, targets: V040_TARGETS)
    write_source(V040)
    commit = git_commit_all!
    binaries = write_binaries(File.join(@temp_dir, "v040-binaries"), targets, version_line: "runewarp #{V040}")
    result = release_archives("package", "--repo-root", @source, "--binaries", binaries, "--version", V040, "--out", out)
    [result, commit]
  end

  def verify_v040(dir, commit, *extra, env: {})
    release_archives("verify", "--dir", dir, "--repo-root", @source, "--version", V040, "--commit", commit, *extra, env: env)
  end

  def test_package_for_a_0_4_release_adds_musl_and_armv7_archives_without_packages
    out = File.join(@temp_dir, "musl-dist")
    result, = package_v040_release!(out)

    assert(result.success?, result.stderr)
    assert_equal(
      %w[
        runewarp-0.4.0-1.aarch64.rpm
        runewarp-0.4.0-1.x86_64.rpm
        runewarp-0.4.0-aarch64-apple-darwin.tar.gz
        runewarp-0.4.0-aarch64-unknown-linux-gnu.tar.gz
        runewarp-0.4.0-aarch64-unknown-linux-musl.tar.gz
        runewarp-0.4.0-armv7-unknown-linux-gnueabihf.tar.gz
        runewarp-0.4.0-sha256sums.txt
        runewarp-0.4.0-x86_64-unknown-linux-gnu.tar.gz
        runewarp-0.4.0-x86_64-unknown-linux-musl.tar.gz
        runewarp_0.4.0_amd64.deb
        runewarp_0.4.0_arm64.deb
      ],
      Dir.children(out).sort
    )
    manifest_names = File.readlines(File.join(out, "runewarp-0.4.0-sha256sums.txt"), chomp: true).map { |line| line.split("  ", 2).last }
    assert_equal(Dir.children(out).sort - ["runewarp-0.4.0-sha256sums.txt"], manifest_names)
    musl_entries = tar_entries(File.join(out, "runewarp-0.4.0-x86_64-unknown-linux-musl.tar.gz")).map { |entry| entry[:name] }
    assert_includes(musl_entries, "runewarp-0.4.0-x86_64-unknown-linux-musl/runewarp")
    assert_includes(musl_entries, "runewarp-0.4.0-x86_64-unknown-linux-musl/systemd/runewarp-relay.service")
    armv7_entries = tar_entries(File.join(out, "runewarp-0.4.0-armv7-unknown-linux-gnueabihf.tar.gz")).map { |entry| entry[:name] }
    assert_includes(armv7_entries, "runewarp-0.4.0-armv7-unknown-linux-gnueabihf/runewarp")
    assert_includes(armv7_entries, "runewarp-0.4.0-armv7-unknown-linux-gnueabihf/systemd/runewarp-endpoint.service")
  end

  def test_package_for_a_0_4_release_rejects_a_missing_musl_binary
    result, = package_v040_release!(File.join(@temp_dir, "musl-dist"), targets: TARGETS + ["x86_64-unknown-linux-musl"])

    refute(result.success?)
    assert_includes(result.stderr, "missing release binaries for aarch64-unknown-linux-musl, armv7-unknown-linux-gnueabihf")
  end

  def test_package_for_a_pre_musl_release_rejects_musl_binaries
    binaries = write_binaries(File.join(@temp_dir, "binaries"), TARGETS + MUSL_TARGETS)
    result = release_archives("package", "--repo-root", @source, "--binaries", binaries, "--version", VERSION, "--out", File.join(@temp_dir, "dist"))

    refute(result.success?)
    assert_includes(result.stderr, "unexpected release binaries: release-binary-aarch64-unknown-linux-musl, release-binary-x86_64-unknown-linux-musl")
  end

  def test_verify_accepts_a_0_4_release_and_checks_its_static_and_armv7_binaries
    out = File.join(@temp_dir, "musl-dist")
    _, commit = package_v040_release!(out)
    result = verify_v040(out, commit, "--run-target", "x86_64-unknown-linux-musl")

    assert(result.success?, result.stderr)
    assert_includes(result.stderr, "x86_64-unknown-linux-musl: Advanced Micro Devices X86-64, static, no program interpreter or shared libraries")
    assert_includes(result.stderr, "aarch64-unknown-linux-musl: AArch64, static, no program interpreter or shared libraries")
    assert_includes(result.stderr, "x86_64-unknown-linux-musl --version: runewarp #{V040}")
    assert_includes(result.stderr, "#{ARMV7}: ARM, /lib/ld-linux-armhf.so.3, needs")
    assert_includes(result.stderr, "#{ARMV7}: hard-float ABI, Tag_CPU_arch v7")
    assert_includes(result.stderr, "#{ARMV7}: highest GLIBC symbol 2.31")
  end

  # The armv7 binary must use the hard-float ABI that armhf systems run, carry no instruction
  # newer than ARMv7 in any linked object (the linker merges Tag_CPU_arch to the newest), and
  # need no glibc above the floor.
  def test_verify_rejects_an_armv7_binary_with_soft_float_newer_instructions_or_newer_glibc
    out = File.join(@temp_dir, "v040-dist")
    _, commit = package_v040_release!(out)
    assert(verify_v040(out, commit).success?)

    {
      { "FAKE_ARM_FLAGS" => "0x5000200, Version5 EABI, soft-float ABI" } => "#{ARMV7}: ELF flags are 0x5000200, Version5 EABI, soft-float ABI, expected the hard-float ABI",
      { "FAKE_ARM_FLAGS" => "0x5000000, Version5 EABI" } => "#{ARMV7}: ELF flags are 0x5000000, Version5 EABI, expected the hard-float ABI",
      { "FAKE_ARM_CPU_ARCH" => "v8" } => "#{ARMV7}: Tag_CPU_arch is v8, expected v7 (no instructions newer than ARMv7)",
      { "FAKE_ARM_CPU_ARCH" => "" } => "#{ARMV7}: Tag_CPU_arch is missing, expected v7 (no instructions newer than ARMv7)",
      { "FAKE_ARMV7_GLIBC" => "2.32" } => "#{ARMV7}: requires GLIBC_2.32, above the 2.31 floor"
    }.each do |env, message|
      result = verify_v040(out, commit, env: env)
      refute(result.success?, env.inspect)
      assert_includes(result.stderr, message, env.inspect)
    end
  end

  def test_verify_of_a_0_4_release_rejects_a_missing_or_extra_archive
    out = File.join(@temp_dir, "musl-dist")
    _, commit = package_v040_release!(out)
    extra = File.join(out, "runewarp-#{V040}-armv7-unknown-linux-musleabihf.tar.gz")
    File.write(extra, "extra")

    result = verify_v040(out, commit)
    refute(result.success?)
    assert_includes(result.stderr, "unexpected release files: #{File.basename(extra)}")

    FileUtils.rm([extra, File.join(out, "runewarp-#{V040}-aarch64-unknown-linux-musl.tar.gz"), File.join(out, "runewarp-#{V040}-#{ARMV7}.tar.gz")])
    result = verify_v040(out, commit)
    refute(result.success?)
    assert_includes(result.stderr, "missing release files: runewarp-#{V040}-aarch64-unknown-linux-musl.tar.gz, runewarp-#{V040}-#{ARMV7}.tar.gz")
  end

  def test_verify_accepts_a_packaged_set_and_runs_the_host_binary
    out = package!(File.join(@temp_dir, "dist"))
    result = verify(out, "--run-target", "x86_64-unknown-linux-gnu")

    assert(result.success?, result.stderr)
    assert_includes(result.stderr, "x86_64-unknown-linux-gnu: highest GLIBC symbol 2.31")
    assert_includes(result.stderr, "x86_64-unknown-linux-gnu --version: runewarp #{VERSION}")
    assert_includes(result.stderr, "done: release archives are verified")
  end

  def test_verify_rejects_a_tampered_manifest
    out = package!(File.join(@temp_dir, "dist"))
    manifest = File.join(out, "runewarp-#{VERSION}-sha256sums.txt")
    File.write(manifest, File.read(manifest).sub(/\A\h{64}/, "0" * 64))

    result = verify(out)
    refute(result.success?)
    assert_includes(result.stderr, "does not match the archives")
  end

  def test_verify_of_a_pre_musl_release_requires_exactly_its_three_archives_and_the_manifest
    out = package!(File.join(@temp_dir, "dist"))
    File.write(File.join(out, "runewarp-#{VERSION}-x86_64-apple-darwin.tar.gz"), "extra")

    result = verify(out)
    refute(result.success?)
    assert_includes(result.stderr, "unexpected release files: runewarp-#{VERSION}-x86_64-apple-darwin.tar.gz")

    FileUtils.rm(File.join(out, "runewarp-#{VERSION}-x86_64-apple-darwin.tar.gz"))
    FileUtils.rm(File.join(out, archive_name("aarch64-apple-darwin")))
    result = verify(out)
    refute(result.success?)
    assert_includes(result.stderr, "missing release files: #{archive_name('aarch64-apple-darwin')}")
  end

  def test_verify_rejects_an_archive_whose_binary_is_not_executable
    out = package!(File.join(@temp_dir, "dist"))
    target = "aarch64-unknown-linux-gnu"
    staging = File.join(@temp_dir, "staging")
    root = "runewarp-#{VERSION}-#{target}"
    run_command("tar", "-xzf", File.join(out, archive_name(target)), "-C", FileUtils.mkdir_p(staging).first)
    File.chmod(0o644, File.join(staging, root, "runewarp"))
    run_command("tar", "-czf", File.join(out, archive_name(target)), root, chdir: staging)
    rewrite_manifest(out)

    result = verify(out)
    refute(result.success?)
    assert_match(/#{Regexp.escape(archive_name(target))}/, result.stderr)
  end

  def rewrite_manifest(out, version: VERSION)
    manifest = Dir.children(out).sort.reject { |name| name.end_with?("-sha256sums.txt") }.map { |name| "#{Digest::SHA256.file(File.join(out, name)).hexdigest}  #{name}\n" }.join
    File.write(File.join(out, "runewarp-#{version}-sha256sums.txt"), manifest)
  end

  # Rewrites one Linux archive from the release source docs, the archive's own binary and the
  # given units, then refreshes the manifest, so only the unit set differs from the contract.
  def rewrite_archive_units(out, target, units)
    root = "runewarp-#{VERSION}-#{target}"
    path = File.join(out, archive_name(target))
    binary = tar_entries(path).find { |entry| entry[:name] == "#{root}/runewarp" }[:data]
    docs = %w[CHANGELOG.md LICENSE README.md].to_h { |name| [name, File.binread(File.join(@source, name))] }
    File.binwrite(path, Runewarp::ReleaseArchives.archive_bytes(VERSION, target, binary, docs, COMMIT_TIME, units))
    rewrite_manifest(out)
  end

  def source_units
    UNITS.to_h { |unit| [unit, unit_text(unit)] }
  end

  def test_verify_rejects_a_linux_archive_missing_a_unit
    out = package!(File.join(@temp_dir, "dist"))
    rewrite_archive_units(out, "aarch64-unknown-linux-gnu", source_units.except("runewarp-relay.service"))

    result = verify(out)
    refute(result.success?)
    assert_includes(result.stderr, archive_name("aarch64-unknown-linux-gnu"))
    assert_includes(result.stderr, "systemd/runewarp-relay.service")
  end

  def test_verify_rejects_a_linux_archive_with_an_extra_unit
    out = package!(File.join(@temp_dir, "dist"))
    rewrite_archive_units(out, "x86_64-unknown-linux-gnu", source_units.merge("runewarp@.service" => "[Unit]\n"))

    result = verify(out)
    refute(result.success?)
    assert_includes(result.stderr, "systemd/runewarp@.service")
  end

  def test_verify_rejects_a_linux_archive_whose_unit_differs_from_the_release_source
    out = package!(File.join(@temp_dir, "dist"))
    rewrite_archive_units(out, "x86_64-unknown-linux-gnu", source_units.merge("runewarp-endpoint.service" => "[Service]\nUser=root\n"))

    result = verify(out)
    refute(result.success?)
    assert_includes(result.stderr, "systemd/runewarp-endpoint.service differs from the release source")
  end

  def test_verify_rejects_a_unit_in_the_macos_archive
    out = package!(File.join(@temp_dir, "dist"))
    rewrite_archive_units(out, "aarch64-apple-darwin", source_units)

    result = verify(out)
    refute(result.success?)
    assert_includes(result.stderr, archive_name("aarch64-apple-darwin"))
  end

  def unit_entry(unit, bytes: unit_text(unit), mode: 0o644)
    require "base64"
    { "dst" => "/usr/lib/systemd/system/#{unit}", "mode" => mode, "owner" => "root", "group" => "root", "type" => "file", "bytes" => Base64.strict_encode64(bytes) }
  end

  def test_package_payloads_install_both_units_as_plain_root_files
    out = package!(File.join(@temp_dir, "dist"))
    package_names.each do |name|
      files = JSON.parse(File.read(File.join(out, name)))["files"]
      units = files.select { |file| file["dst"].start_with?("/usr/lib/systemd/system/") }

      assert_equal(UNITS.map { |unit| "/usr/lib/systemd/system/#{unit}" }, units.map { |file| file["dst"] }.sort, name)
      units.each do |file|
        assert_equal([0o644, "root", "root", "file"], [file["mode"], file["owner"], file["group"], file["type"]], "#{name} #{file['dst']}")
        assert_equal(unit_text(File.basename(file["dst"])), Base64.decode64(file["bytes"]), "#{name} #{file['dst']}")
      end
    end
  end

  def test_verify_rejects_packages_with_a_missing_extra_changed_or_loose_unit
    {
      "missing" => ->(files) { files.reject! { |file| file["dst"].end_with?("runewarp-relay.service") } },
      "extra" => ->(files) { files << unit_entry("runewarp@.service") },
      "changed" => ->(files) { files.find { |file| file["dst"].end_with?("runewarp-endpoint.service") }.replace(unit_entry("runewarp-endpoint.service", bytes: "[Service]\nUser=root\n")) },
      "loose" => ->(files) { files.find { |file| file["dst"].end_with?("runewarp-relay.service") }["mode"] = 0o755 }
    }.each do |label, mutation|
      ["runewarp_#{VERSION}_arm64.deb", "runewarp-#{VERSION}-1.x86_64.rpm"].each do |pkg_name|
        out = package!(File.join(@temp_dir, "#{label}-#{pkg_name}"))
        mutate_package(out, pkg_name) { |data| mutation.call(data["files"]) }

        result = verify(out)
        refute(result.success?, "#{pkg_name} with a #{label} unit must fail verify")
        assert_includes(result.stderr, pkg_name, label)
      end
    end
  end

  def test_verify_rejects_a_glibc_symbol_above_the_floor
    out = package!(File.join(@temp_dir, "dist"))
    result = verify(out, env: { "FAKE_GLIBC" => "2.34" })

    refute(result.success?)
    assert_includes(result.stderr, "requires GLIBC_2.34, above the 2.31 floor")
  end

  def test_verify_rejects_the_wrong_elf_machine
    out = package!(File.join(@temp_dir, "dist"))
    result = verify(out, env: { "FAKE_MACHINE_aarch64_unknown_linux_gnu" => "Advanced Micro Devices X86-64" })

    refute(result.success?)
    assert_includes(result.stderr, "aarch64-unknown-linux-gnu: ELF machine is Advanced Micro Devices X86-64, expected AArch64")
  end

  def test_verify_rejects_the_wrong_interpreter
    out = package!(File.join(@temp_dir, "dist"))
    result = verify(out, env: { "FAKE_INTERPRETER" => "/lib/ld-musl-x86_64.so.1" })

    refute(result.success?)
    assert_includes(result.stderr, "interpreter is /lib/ld-musl-x86_64.so.1")

    # A static musl target must have no interpreter at all.
    musl_out = File.join(@temp_dir, "musl-dist")
    _, commit = package_v040_release!(musl_out)
    result = verify_v040(musl_out, commit, env: { "FAKE_MUSL_INTERPRETER" => "/lib/ld-musl-x86_64.so.1" })

    refute(result.success?)
    assert_includes(result.stderr, "aarch64-unknown-linux-musl: has program interpreter /lib/ld-musl-x86_64.so.1, expected a static binary")
  end

  def test_verify_rejects_a_musl_binary_with_a_dynamic_dependency
    out = File.join(@temp_dir, "musl-dist")
    _, commit = package_v040_release!(out)
    result = verify_v040(out, commit, env: { "FAKE_MUSL_NEEDED" => "libc.musl-x86_64.so.1" })

    refute(result.success?)
    assert_includes(result.stderr, "aarch64-unknown-linux-musl: needs shared libraries libc.musl-x86_64.so.1, expected a static binary")
  end

  def test_verify_rejects_unexpected_shared_libraries
    out = package!(File.join(@temp_dir, "dist"))
    result = verify(out, env: { "FAKE_NEEDED" => "libc.so.6 libssl.so.3" })

    refute(result.success?)
    assert_includes(result.stderr, "needs unexpected shared libraries: libssl.so.3")
  end

  def test_verify_rejects_the_wrong_version_output
    binaries = write_binaries(File.join(@temp_dir, "binaries"), version_line: "runewarp 0.2.0")
    out = package!(File.join(@temp_dir, "dist"), binaries: binaries)
    result = verify(out, "--run-target", "x86_64-unknown-linux-gnu")

    refute(result.success?)
    assert_includes(result.stderr, "--version printed \"runewarp 0.2.0\", expected exactly \"runewarp #{VERSION}\"")
  end

  def mutate_package(dir, name, version: VERSION)
    path = File.join(dir, name)
    data = JSON.parse(File.read(path))
    yield data
    File.write(path, JSON.generate(data))
    rewrite_manifest(dir, version: version)
  end

  def test_package_and_verify_map_dev_version_to_tilde_dev_and_set_rpm_release_only_for_rpm
    dev_version = "0.3.0-dev"
    write_source(dev_version)
    dev_commit = git_commit_all!
    binaries = write_binaries(File.join(@temp_dir, "dev-binaries"), version_line: "runewarp #{dev_version} (#{dev_commit[0, 12]})")
    out = File.join(@temp_dir, "dev-dist")

    pkg = release_archives("package", "--repo-root", @source, "--binaries", binaries, "--version", dev_version, "--out", out)
    assert(pkg.success?, pkg.stderr)
    assert_equal(release_file_names(version: dev_version), Dir.children(out).sort)

    deb_data = JSON.parse(File.read(File.join(out, "runewarp_0.3.0~dev_amd64.deb")))
    assert_equal("0.3.0~dev", deb_data["version"])
    assert_nil(deb_data["release"])

    rpm_data = JSON.parse(File.read(File.join(out, "runewarp-0.3.0~dev-1.x86_64.rpm")))
    assert_equal("0.3.0~dev", rpm_data["version"])
    assert_equal("1", rpm_data["release"])
    assert_equal("runewarp-release", rpm_data.dig("rpm", "buildhost"))

    result = release_archives("verify", "--dir", out, "--repo-root", @source, "--version", dev_version, "--commit", dev_commit, "--run-target", "x86_64-unknown-linux-gnu")
    assert(result.success?, result.stderr)
  end

  def test_package_and_verify_derive_libgcc_dependency_from_dt_needed
    out = File.join(@temp_dir, "no-libgcc-dist")
    binaries = write_binaries(File.join(@temp_dir, "no-libgcc-binaries"))
    env = { "FAKE_NEEDED" => "libc.so.6 libm.so.6" }

    pkg = release_archives("package", "--repo-root", @source, "--binaries", binaries, "--version", VERSION, "--out", out, env: env)
    assert(pkg.success?, pkg.stderr)

    deb_data = JSON.parse(File.read(File.join(out, "runewarp_#{VERSION}_amd64.deb")))
    assert_equal(["libc6 (>= 2.31)"], deb_data["depends"])
    rpm_data = JSON.parse(File.read(File.join(out, "runewarp-#{VERSION}-1.x86_64.rpm")))
    assert_equal(["glibc >= 2.31"], rpm_data["depends"])

    assert(verify(out, env: env).success?)
    # Verification must reject when the binary's DT_NEEDED disagrees with declared Depends.
    mismatched = verify(out)
    refute(mismatched.success?)
    assert_includes(mismatched.stderr, "Depends")
  end

  def test_verify_rejects_a_wrong_payload_package_even_with_a_recomputed_manifest
    require "base64"
    %w[runewarp_0.3.0_amd64.deb runewarp-0.3.0-1.aarch64.rpm].each do |pkg_name|
      out = package!(File.join(@temp_dir, "tamper-#{pkg_name}"))
      mutate_package(out, pkg_name) do |data|
        bin = data["files"].find { |f| f["dst"] == "/usr/bin/runewarp" }
        bin["bytes"] = Base64.strict_encode64("#!/bin/sh\necho tampered\n")
      end

      result = verify(out)
      refute(result.success?, "#{pkg_name} with wrong binary must fail verify")
      assert_includes(result.stderr, pkg_name)
      assert_includes(result.stderr, "differs from the archive binary")
    end
  end

  def test_verify_rejects_packages_with_scripts_or_triggers
    out_deb = package!(File.join(@temp_dir, "deb-script"))
    mutate_package(out_deb, "runewarp_#{VERSION}_amd64.deb") do |data|
      data["control_files"] << "postinst"
    end
    res_deb = verify(out_deb)
    refute(res_deb.success?)
    assert_includes(res_deb.stderr, "postinst")

    out_rpm = package!(File.join(@temp_dir, "rpm-script"))
    mutate_package(out_rpm, "runewarp-#{VERSION}-1.x86_64.rpm") do |data|
      data["scripts"] = "postinstall scriptlet (using /bin/sh):\necho hi\n"
    end
    res_rpm = verify(out_rpm)
    refute(res_rpm.success?)
    assert_includes(res_rpm.stderr, "scripts")

    out_trig = package!(File.join(@temp_dir, "rpm-trigger"))
    mutate_package(out_trig, "runewarp-#{VERSION}-1.aarch64.rpm") do |data|
      data["triggers"] = "triggerin scriptlet\n"
    end
    res_trig = verify(out_trig)
    refute(res_trig.success?)
    assert_includes(res_trig.stderr, "triggers")

    out_ftrig = package!(File.join(@temp_dir, "rpm-filetrigger"))
    mutate_package(out_ftrig, "runewarp-#{VERSION}-1.x86_64.rpm") do |data|
      data["filetriggers"] = "filetriggerin scriptlet\n"
    end
    res_ftrig = verify(out_ftrig)
    refute(res_ftrig.success?)
    assert_includes(res_ftrig.stderr, "file triggers")
  end

  def test_verify_rejects_wrong_package_headers_modes_owners_and_docs
    require "base64"
    out_mode = package!(File.join(@temp_dir, "bad-mode"))
    mutate_package(out_mode, "runewarp_#{VERSION}_amd64.deb") do |data|
      data["files"].find { |f| f["dst"] == "/usr/bin/runewarp" }["mode"] = 0o644
    end
    refute(verify(out_mode).success?)

    out_owner = package!(File.join(@temp_dir, "bad-owner"))
    mutate_package(out_owner, "runewarp-#{VERSION}-1.x86_64.rpm") do |data|
      data["files"].find { |f| f["dst"] == "/usr/bin/runewarp" }["owner"] = "nobody"
    end
    refute(verify(out_owner).success?)

    out_doc = package!(File.join(@temp_dir, "bad-doc"))
    mutate_package(out_doc, "runewarp_#{VERSION}_arm64.deb") do |data|
      data["files"].find { |f| f["dst"] == "/usr/share/doc/runewarp/copyright" }["bytes"] = Base64.strict_encode64("MIT\n")
    end
    refute(verify(out_doc).success?)

    out_host = package!(File.join(@temp_dir, "bad-host"))
    mutate_package(out_host, "runewarp-#{VERSION}-1.x86_64.rpm") do |data|
      data["rpm"]["buildhost"] = "runner-123"
    end
    refute(verify(out_host).success?)

    out_license = package!(File.join(@temp_dir, "bad-deb-license"))
    mutate_package(out_license, "runewarp_#{VERSION}_amd64.deb") do |data|
      data["deb"]["fields"].delete("License")
    end
    refute(verify(out_license).success?)

    out_config_flag = package!(File.join(@temp_dir, "bad-rpm-config-flag"))
    mutate_package(out_config_flag, "runewarp-#{VERSION}-1.x86_64.rpm") do |data|
      data["files"].find { |f| f["dst"] == "/usr/share/doc/runewarp/README.md" }["flags"] = "c"
    end
    refute(verify(out_config_flag).success?)
  end

  def smoke(target, binary, version: VERSION, env: {})
    release_archives("smoke", "--target", target, "--binary", binary, "--version", version, "--commit", @commit, env: env)
  end

  def single_binary(target, **options)
    path = File.join(@temp_dir, "single", target, "runewarp")
    FileUtils.mkdir_p(File.dirname(path))
    write_executable(path, fake_binary(target, **options))
    path
  end

  def test_smoke_runs_the_linux_binary_natively
    result = smoke("x86_64-unknown-linux-gnu", single_binary("x86_64-unknown-linux-gnu"))

    assert(result.success?, result.stderr)
    assert_includes(result.stderr, "done: x86_64-unknown-linux-gnu binary passes its native smoke test")
  end

  def test_smoke_expects_the_short_commit_for_dev_builds
    dev_line = "runewarp 0.3.0-dev (#{@commit[0, 12]})"
    passing = smoke("x86_64-unknown-linux-gnu", single_binary("x86_64-unknown-linux-gnu", version_line: dev_line), version: "0.3.0-dev")
    assert(passing.success?, passing.stderr)

    failing = smoke("x86_64-unknown-linux-gnu", single_binary("x86_64-unknown-linux-gnu", version_line: "runewarp 0.3.0-dev"), version: "0.3.0-dev")
    refute(failing.success?)
    assert_includes(failing.stderr, "expected exactly #{dev_line.inspect}")
  end

  def test_smoke_checks_the_macos_signature_architecture_and_minimum_os
    binary = single_binary("aarch64-apple-darwin")
    assert(smoke("aarch64-apple-darwin", binary).success?)

    unsigned = smoke("aarch64-apple-darwin", binary, env: { "FAKE_CODESIGN_STATUS" => "1" })
    refute(unsigned.success?)
    assert_includes(unsigned.stderr, "codesign -v")

    newer = smoke("aarch64-apple-darwin", binary, env: { "FAKE_MINOS" => "12.0" })
    refute(newer.success?)
    assert_includes(newer.stderr, "minimum macOS is 12.0, expected 11.0")

    intel = smoke("aarch64-apple-darwin", binary, env: { "FAKE_ARCHS" => "x86_64" })
    refute(intel.success?)
    assert_includes(intel.stderr, "architectures are x86_64, expected arm64")
  end

  def test_smoke_images_runs_the_binary_in_each_clean_distro_image
    log = File.join(@temp_dir, "docker.log")
    binary = single_binary("x86_64-unknown-linux-gnu")
    result = release_archives("smoke-images", "--binary", binary, "--version", VERSION, "--commit", @commit, env: { "FAKE_DOCKER_LOG" => log })

    assert(result.success?, result.stderr)
    runs = File.readlines(log, chomp: true)
    %w[debian:11 debian:13 ubuntu:26.04 rockylinux/rockylinux:9 fedora:latest].each do |image|
      assert(runs.any? { |run| run.include?(" #{image} ") && run.end_with?("--version") }, "missing --version run in #{image}")
      assert(runs.any? { |run| run.include?(" #{image} ") && run.end_with?("--help") }, "missing --help run in #{image}")
    end
  end

  def test_smoke_images_runs_a_musl_binary_in_alpine_and_the_glibc_floor_image
    log = File.join(@temp_dir, "docker.log")
    binary = single_binary("x86_64-unknown-linux-musl")
    result = release_archives("smoke-images", "--target", "x86_64-unknown-linux-musl", "--binary", binary, "--version", VERSION, "--commit", @commit, env: { "FAKE_DOCKER_LOG" => log })

    assert(result.success?, result.stderr)
    runs = File.readlines(log, chomp: true)
    assert_equal(%w[alpine:3.23 alpine:3.23 debian:11 debian:11], runs.map { |run| run.split[-3] })
    assert(runs.all? { |run| run.include?("--platform linux/amd64") }, runs.join("\n"))
  end

  RASPIOS_IMAGE = "runewarp-smoke/raspios:bullseye-2024-10-22"

  # No runner executes AArch32 code, so the armv7 binary runs under qemu-user as a Pi 2's
  # Cortex-A7, in the Raspberry Pi OS Bullseye root filesystem and in Debian 11 armhf.
  def test_smoke_images_runs_an_armv7_binary_under_qemu_as_a_pi_2_in_raspberry_pi_os_and_debian_11
    log = File.join(@temp_dir, "docker.log")
    binary = single_binary(ARMV7)
    result = release_archives("smoke-images", "--target", ARMV7, "--binary", binary, "--version", VERSION, "--commit", @commit, env: { "FAKE_DOCKER_LOG" => log, "FAKE_DOCKER_IMAGES" => RASPIOS_IMAGE })

    assert(result.success?, result.stderr)
    runs = File.readlines(log, chomp: true).select { |line| line.start_with?("run ") }
    assert_equal([RASPIOS_IMAGE, RASPIOS_IMAGE, "debian:11", "debian:11"], runs.map { |run| run.split[-3] })
    assert(runs.all? { |run| run.include?("--platform linux/arm/v7 -e QEMU_CPU=cortex-a7 ") }, runs.join("\n"))
    refute(File.readlines(log, chomp: true).any? { |line| line.start_with?("import ") }, "a present root filesystem is not imported again")
  end

  # The root filesystem comes from the official image pinned by SHA-256, extracted in a helper
  # container without loop mounts, and imported as an armv7 image.
  def test_smoke_images_imports_the_pinned_raspberry_pi_os_root_filesystem_when_missing
    log = File.join(@temp_dir, "docker.log")
    binary = single_binary(ARMV7)
    result = release_archives("smoke-images", "--target", ARMV7, "--binary", binary, "--version", VERSION, "--commit", @commit, env: { "FAKE_DOCKER_LOG" => log })

    assert(result.success?, result.stderr)
    calls = File.readlines(log, chomp: true)
    extract = File.read(log)[/^run --rm -i .*?^tar -C rootfs -c \.$/m]
    refute_nil(extract, "the extractor container runs")
    assert_includes(extract, "RASPIOS_URL=https://downloads.raspberrypi.com/raspios_oldstable_lite_armhf/images/raspios_oldstable_lite_armhf-2024-10-28/2024-10-22-raspios-bullseye-armhf-lite.img.xz")
    assert_includes(extract, "RASPIOS_SHA256=45dd65d579ec2b106a1e3181032144406eab61df892fcd2da8d83382fa4f7e51")
    assert_includes(extract, "sha256sum -c")
    assert_includes(calls, "import --platform linux/arm/v7 - #{RASPIOS_IMAGE}")
    assert_operator(calls.index("import --platform linux/arm/v7 - #{RASPIOS_IMAGE}"), :<, calls.index { |call| call.start_with?("run ") && call.end_with?("--version") })
    assert_includes(result.stderr, "imported #{RASPIOS_IMAGE}")
  end

  def test_smoke_images_fails_and_drops_a_partial_image_when_the_root_filesystem_import_fails
    log = File.join(@temp_dir, "docker.log")
    binary = single_binary(ARMV7)
    result = release_archives("smoke-images", "--target", ARMV7, "--binary", binary, "--version", VERSION, "--commit", @commit, env: { "FAKE_DOCKER_LOG" => log, "FAKE_ROOTFS_FAIL" => "1" })

    refute(result.success?)
    assert_includes(result.stderr, "failed to import the Raspberry Pi OS root filesystem")
    calls = File.readlines(log, chomp: true)
    assert_equal("image rm --force #{RASPIOS_IMAGE}", calls.last)
    refute(calls.any? { |call| call.start_with?("run ") && call.end_with?("--version") })
  end

  def test_smoke_images_fails_when_a_distro_cannot_run_the_binary
    log = File.join(@temp_dir, "docker.log")
    binary = single_binary("x86_64-unknown-linux-gnu")
    result = release_archives("smoke-images", "--binary", binary, "--version", VERSION, "--commit", @commit, env: { "FAKE_DOCKER_LOG" => log, "FAKE_DOCKER_FAIL_IMAGE" => "debian:11" })

    refute(result.success?)
    assert_includes(result.stderr, "debian:11")
  end

  def test_smoke_packages_installs_checks_and_uninstalls_deb_and_rpm_via_docker
    log = File.join(@temp_dir, "docker.log")
    out = package!(File.join(@temp_dir, "dist"))
    result = release_archives("smoke-packages", "--dir", out, "--repo-root", @source, "--target", "x86_64-unknown-linux-gnu", "--version", VERSION, "--commit", @commit, env: { "FAKE_DOCKER_LOG" => log })

    assert(result.success?, result.stderr)
    runs = File.readlines(log, chomp: true)
    assert_equal(5, runs.length)
    %w[debian:11 debian:13 ubuntu:26.04].each do |image|
      run = runs.find { |line| line.include?(" #{image} ") }
      refute_nil(run, "missing smoke-packages run for #{image}")
      assert_includes(run, "apt-get install")
      assert_includes(run, "/opt/runewarp/runewarp_#{VERSION}_amd64.deb")
      assert_includes(run, "runewarp --version")
      assert_includes(run, "runewarp --help")
      assert_includes(run, "apt-get remove")
      assert_includes(run, "/usr/bin/runewarp")
      assert_unit_checks(run)
    end
    %w[rockylinux/rockylinux:9 fedora:latest].each do |image|
      run = runs.find { |line| line.include?(" #{image} ") }
      refute_nil(run, "missing smoke-packages run for #{image}")
      assert_includes(run, "dnf install")
      assert_includes(run, "/opt/runewarp/runewarp-#{VERSION}-1.x86_64.rpm")
      assert_includes(run, "runewarp --version")
      assert_includes(run, "runewarp --help")
      assert_includes(run, "dnf remove")
      assert_includes(run, "/usr/bin/runewarp")
      assert_unit_checks(run)
    end
  end

  # Each installed unit must be a root-owned 0644 file with the release source bytes, and
  # gone after uninstall.
  def assert_unit_checks(run)
    UNITS.each do |unit|
      path = "/usr/lib/systemd/system/#{unit}"
      assert_includes(run, "stat -c '%a %U %G' #{path}")
      assert_includes(run, Digest::SHA256.hexdigest(unit_text(unit)))
      assert_includes(run, "test ! -e #{path}")
    end
    # The package's own file list, so a unit at any other path fails too.
    expected = UNITS.map { |unit| "/usr/lib/systemd/system/#{unit}" }.join(" ")
    assert_match(/(dpkg-query -L|rpm -ql) runewarp \| grep '/, run)
    assert_includes(run, "= '#{expected}'")
    install, removal = run.split(/apt-get remove|dnf remove/, 2)
    assert_includes(install, "sha256sum")
    assert_includes(removal, "test ! -e /usr/lib/systemd/system/runewarp-endpoint.service")
  end

  def test_smoke_packages_for_a_unit_less_release_requires_that_no_unit_is_installed
    FileUtils.rm_rf(File.join(@source, "packaging", "systemd"))
    @commit = git_commit_all!
    log = File.join(@temp_dir, "docker.log")
    out = package!(File.join(@temp_dir, "dist"))
    result = release_archives("smoke-packages", "--dir", out, "--repo-root", @source, "--target", "x86_64-unknown-linux-gnu", "--version", VERSION, "--commit", @commit, env: { "FAKE_DOCKER_LOG" => log })

    assert(result.success?, result.stderr)
    File.readlines(log, chomp: true).each do |run|
      install = run.split(/apt-get remove|dnf remove/, 2).first
      refute_includes(install, "sha256sum")
      UNITS.each { |unit| assert_includes(install, "test ! -e /usr/lib/systemd/system/#{unit}") }
    end
  end

  def test_smoke_packages_fails_when_a_distro_image_fails
    log = File.join(@temp_dir, "docker.log")
    out = package!(File.join(@temp_dir, "dist"))
    result = release_archives("smoke-packages", "--dir", out, "--repo-root", @source, "--target", "aarch64-unknown-linux-gnu", "--version", VERSION, "--commit", @commit, env: { "FAKE_DOCKER_LOG" => log, "FAKE_DOCKER_FAIL_IMAGE" => "fedora:latest" })

    refute(result.success?)
    assert_includes(result.stderr, "fedora:latest")
  end

  def test_smoke_packages_fails_when_help_prints_usage_but_exits_nonzero
    out = package!(File.join(@temp_dir, "dist"))
    stub_bin = File.join(@temp_dir, "smoke-stubs")
    FileUtils.mkdir_p(stub_bin)
    write_executable(File.join(stub_bin, "apt-get"), "#!/bin/sh\nexit 0\n")
    write_executable(File.join(stub_bin, "dnf"), "#!/bin/sh\nexit 0\n")
    write_executable(File.join(stub_bin, "runewarp"), <<~SH)
      #!/bin/sh
      case "$1" in
        --version) echo "runewarp #{VERSION}" ;;
        --help) echo "Usage: runewarp <COMMAND>"; exit 7 ;;
      esac
    SH

    result = release_archives(
      "smoke-packages", "--dir", out, "--repo-root", @source, "--target", "x86_64-unknown-linux-gnu", "--version", VERSION, "--commit", @commit,
      env: {
        "PATH" => "#{@bin_dir}:#{stub_bin}:#{ENV.fetch('PATH')}",
        "FAKE_DOCKER_EXEC_SMOKE_SH" => "1"
      }
    )

    refute(result.success?, "smoke-packages must fail when --help exits nonzero even if it printed usage")
  end

  def test_verify_published_packages_downloads_checks_tarballs_and_packages_and_smokes_both_architectures
    out = package!(File.join(@temp_dir, "dist"))
    docker_log = File.join(@temp_dir, "pub-docker.log")
    gh_log = File.join(@temp_dir, "pub-gh.log")
    write_executable(File.join(@bin_dir, "gh"), <<~'RUBY')
      #!/usr/bin/env ruby
      require "fileutils"
      File.open(ENV.fetch("FAKE_GH_LOG"), "a") { |log| log.puts(ARGV.join(" ")) }
      dir = ARGV[ARGV.index("--dir") + 1]
      FileUtils.mkdir_p(dir)
      Dir.children(ENV.fetch("FAKE_RELEASE_DIR")).each do |name|
        next unless name.end_with?(".tar.gz", ".deb", ".rpm", "-sha256sums.txt")
        FileUtils.cp(File.join(ENV.fetch("FAKE_RELEASE_DIR"), name), File.join(dir, name))
      end
    RUBY

    result = run_command(
      ruby_script("scripts", "verify-published-packages"),
      "--tag", "v#{VERSION}",
      "--repo-root", @source,
      env: {
        "PATH" => "#{@bin_dir}:#{ENV.fetch('PATH')}",
        "FAKE_DOCKER_LOG" => docker_log,
        "FAKE_GH_LOG" => gh_log,
        "FAKE_RELEASE_DIR" => out
      }
    )

    assert(result.success?, result.stderr)
    gh_calls = File.readlines(gh_log, chomp: true)
    assert_equal(1, gh_calls.length)
    assert_includes(gh_calls.first, "release download v#{VERSION} --repo runewarp/runewarp")
    assert_includes(gh_calls.first, "--pattern *.tar.gz")

    runs = File.readlines(docker_log, chomp: true)
    assert_equal(10, runs.length, "expected 5 distro images x 2 architectures = 10 docker runs")
    assert(runs.any? { |line| line.include?("--platform linux/amd64") && line.include?("runewarp_#{VERSION}_amd64.deb") })
    assert(runs.any? { |line| line.include?("--platform linux/arm64") && line.include?("runewarp_#{VERSION}_arm64.deb") })
    assert(runs.any? { |line| line.include?("--platform linux/amd64") && line.include?("runewarp-#{VERSION}-1.x86_64.rpm") })
    assert(runs.any? { |line| line.include?("--platform linux/arm64") && line.include?("runewarp-#{VERSION}-1.aarch64.rpm") })
  end

  def test_verify_published_packages_target_flag_smokes_only_the_native_target
    out = package!(File.join(@temp_dir, "dist"))
    docker_log = File.join(@temp_dir, "pub-docker-native.log")
    gh_log = File.join(@temp_dir, "pub-gh-native.log")
    write_executable(File.join(@bin_dir, "gh"), <<~'RUBY')
      #!/usr/bin/env ruby
      require "fileutils"
      File.open(ENV.fetch("FAKE_GH_LOG"), "a") { |log| log.puts(ARGV.join(" ")) }
      dir = ARGV[ARGV.index("--dir") + 1]
      FileUtils.mkdir_p(dir)
      Dir.children(ENV.fetch("FAKE_RELEASE_DIR")).each do |name|
        next unless name.end_with?(".tar.gz", ".deb", ".rpm", "-sha256sums.txt")
        FileUtils.cp(File.join(ENV.fetch("FAKE_RELEASE_DIR"), name), File.join(dir, name))
      end
    RUBY

    result = run_command(
      ruby_script("scripts", "verify-published-packages"),
      "--tag", "v#{VERSION}",
      "--repo-root", @source,
      "--target", "aarch64-unknown-linux-gnu",
      env: {
        "PATH" => "#{@bin_dir}:#{ENV.fetch('PATH')}",
        "FAKE_DOCKER_LOG" => docker_log,
        "FAKE_GH_LOG" => gh_log,
        "FAKE_RELEASE_DIR" => out
      }
    )

    assert(result.success?, result.stderr)
    runs = File.readlines(docker_log, chomp: true)
    assert_equal(5, runs.length, "expected 5 distro images for one native architecture")
    assert(runs.all? { |line| line.include?("--platform linux/arm64") }, "each probe must run on the target's own platform")
    assert(runs.any? { |line| line.include?("runewarp_#{VERSION}_arm64.deb") })
    assert(runs.any? { |line| line.include?("runewarp-#{VERSION}-1.aarch64.rpm") })
  end

  def fake_gh_release(dir)
    write_executable(File.join(@bin_dir, "gh"), <<~'RUBY')
      #!/usr/bin/env ruby
      require "fileutils"
      dir = ARGV[ARGV.index("--dir") + 1]
      FileUtils.mkdir_p(dir)
      Dir.children(ENV.fetch("FAKE_RELEASE_DIR")).each do |name|
        next unless name.end_with?(".tar.gz", ".deb", ".rpm", "-sha256sums.txt")
        FileUtils.cp(File.join(ENV.fetch("FAKE_RELEASE_DIR"), name), File.join(dir, name))
      end
    RUBY
    { "PATH" => "#{@bin_dir}:#{ENV.fetch('PATH')}", "FAKE_RELEASE_DIR" => dir }
  end

  def verify_published_tag(tag, *extra, env:)
    run_command(ruby_script("scripts", "verify-published-packages"), "--tag", tag, "--repo-root", @source, *extra, env: env)
  end

  def test_verify_published_packages_runs_a_musl_target_archive_on_its_platform
    out = File.join(@temp_dir, "musl-dist")
    result, = package_v040_release!(out)
    assert(result.success?, result.stderr)
    docker_log = File.join(@temp_dir, "pub-musl-docker.log")

    result = verify_published_tag("v#{V040}", "--target", "aarch64-unknown-linux-musl", env: fake_gh_release(out).merge("FAKE_DOCKER_LOG" => docker_log))

    assert(result.success?, result.stderr)
    assert_includes(result.stderr, "runewarp-#{V040}-aarch64-unknown-linux-musl.tar.gz: matches runewarp-#{V040}-sha256sums.txt")
    runs = File.readlines(docker_log, chomp: true)
    assert_equal(%w[alpine:3.23 alpine:3.23 debian:11 debian:11], runs.map { |run| run.split[-3] })
    assert(runs.all? { |run| run.include?("--platform linux/arm64") }, runs.join("\n"))
  end

  def test_verify_published_packages_runs_the_armv7_archive_under_qemu
    out = File.join(@temp_dir, "v040-dist")
    result, = package_v040_release!(out)
    assert(result.success?, result.stderr)
    docker_log = File.join(@temp_dir, "pub-armv7-docker.log")

    result = verify_published_tag("v#{V040}", "--target", ARMV7, env: fake_gh_release(out).merge("FAKE_DOCKER_LOG" => docker_log, "FAKE_DOCKER_IMAGES" => RASPIOS_IMAGE))

    assert(result.success?, result.stderr)
    assert_includes(result.stderr, "runewarp-#{V040}-#{ARMV7}.tar.gz: matches runewarp-#{V040}-sha256sums.txt")
    runs = File.readlines(docker_log, chomp: true).select { |line| line.start_with?("run ") }
    assert_equal([RASPIOS_IMAGE, RASPIOS_IMAGE, "debian:11", "debian:11"], runs.map { |run| run.split[-3] })
    assert(runs.all? { |run| run.include?("--platform linux/arm/v7 -e QEMU_CPU=cortex-a7 ") }, runs.join("\n"))
  end

  def test_verify_published_packages_accepts_a_pre_musl_release_on_a_musl_leg
    out = package!(File.join(@temp_dir, "dist"))
    docker_log = File.join(@temp_dir, "pub-pre-musl-docker.log")

    result = verify_published_tag("v#{VERSION}", "--target", "x86_64-unknown-linux-musl", env: fake_gh_release(out).merge("FAKE_DOCKER_LOG" => docker_log))

    assert(result.success?, result.stderr)
    assert_includes(result.stderr, "checksum manifest runewarp-#{VERSION}-sha256sums.txt verified")
    assert_includes(result.stderr, "v#{VERSION} predates x86_64-unknown-linux-musl")
    refute(File.exist?(docker_log), "a release without the target runs no probe")
  end

  def test_verify_published_packages_rejects_a_0_4_release_missing_a_musl_archive
    out = File.join(@temp_dir, "musl-dist")
    package_v040_release!(out)
    FileUtils.rm(File.join(out, "runewarp-#{V040}-x86_64-unknown-linux-musl.tar.gz"))

    result = verify_published_tag("v#{V040}", "--target", "x86_64-unknown-linux-gnu", env: fake_gh_release(out))

    refute(result.success?)
    assert_includes(result.stderr, "published asset runewarp-#{V040}-x86_64-unknown-linux-musl.tar.gz was not downloaded")
  end

  def test_verify_published_packages_fails_when_a_tarball_digest_mismatches_manifest
    out = package!(File.join(@temp_dir, "dist"))
    tampered = File.join(@temp_dir, "tampered")
    FileUtils.cp_r(out, tampered)
    File.write(File.join(tampered, "runewarp-#{VERSION}-aarch64-apple-darwin.tar.gz"), "corrupt")
    docker_log = File.join(@temp_dir, "pub-docker-bad.log")
    write_executable(File.join(@bin_dir, "gh"), <<~'RUBY')
      #!/usr/bin/env ruby
      require "fileutils"
      dir = ARGV[ARGV.index("--dir") + 1]
      FileUtils.mkdir_p(dir)
      Dir.children(ENV.fetch("FAKE_RELEASE_DIR")).each do |name|
        next unless name.end_with?(".tar.gz", ".deb", ".rpm", "-sha256sums.txt")
        FileUtils.cp(File.join(ENV.fetch("FAKE_RELEASE_DIR"), name), File.join(dir, name))
      end
    RUBY

    result = run_command(
      ruby_script("scripts", "verify-published-packages"),
      "--tag", "v#{VERSION}",
      "--repo-root", @source,
      "--target", "x86_64-unknown-linux-gnu",
      env: {
        "PATH" => "#{@bin_dir}:#{ENV.fetch('PATH')}",
        "FAKE_DOCKER_LOG" => docker_log,
        "FAKE_RELEASE_DIR" => tampered
      }
    )

    refute(result.success?)
    assert_includes(result.stderr, "does not match manifest")
    refute(File.exist?(docker_log))
  end

  def install_fake_release_download
    write_executable(File.join(@bin_dir, "gh"), <<~'RUBY')
      #!/usr/bin/env ruby
      require "fileutils"
      dir = ARGV[ARGV.index("--dir") + 1]
      FileUtils.mkdir_p(dir)
      Dir.children(ENV.fetch("FAKE_RELEASE_DIR")).each do |name|
        next unless name.end_with?(".tar.gz", ".deb", ".rpm", "-sha256sums.txt")
        FileUtils.cp(File.join(ENV.fetch("FAKE_RELEASE_DIR"), name), File.join(dir, name))
      end
    RUBY
  end

  def verify_published(release_dir, repo_root: @source)
    run_command(
      ruby_script("scripts", "verify-published-packages"),
      "--tag", "v#{VERSION}", "--repo-root", repo_root, "--target", "x86_64-unknown-linux-gnu",
      env: { "PATH" => "#{@bin_dir}:#{ENV.fetch('PATH')}", "FAKE_DOCKER_LOG" => File.join(@temp_dir, "published-docker.log"), "FAKE_RELEASE_DIR" => release_dir }
    )
  end

  # Manual Publish recovery runs newer automation against an older release: the contract
  # comes from the release commit, so a unit-less release still verifies.
  def test_verify_published_packages_accepts_a_unit_less_release_against_its_unit_less_source
    install_fake_release_download
    FileUtils.rm_rf(File.join(@source, "packaging", "systemd"))
    @commit = git_commit_all!
    out = package!(File.join(@temp_dir, "dist"))

    result = verify_published(out)
    assert(result.success?, result.stderr)
    assert_includes(result.stderr, "Release contract: base")
  end

  def test_verify_published_packages_rejects_a_unit_bearing_release_missing_a_unit
    install_fake_release_download
    out = package!(File.join(@temp_dir, "dist"))
    rewrite_archive_units(out, "aarch64-unknown-linux-gnu", source_units.except("runewarp-endpoint.service"))

    result = verify_published(out)
    refute(result.success?)
    assert_includes(result.stderr, "#{archive_name('aarch64-unknown-linux-gnu')}: systemd units runewarp-relay.service, expected runewarp-endpoint.service, runewarp-relay.service")
  end

  def test_verify_published_packages_rejects_units_in_a_unit_less_release
    install_fake_release_download
    out = package!(File.join(@temp_dir, "dist"))
    unit_less_source = File.join(@temp_dir, "unit-less-source")
    FileUtils.cp_r(@source, unit_less_source)
    FileUtils.rm_rf(File.join(unit_less_source, "packaging", "systemd"))

    result = verify_published(out, repo_root: unit_less_source)
    refute(result.success?)
    assert_includes(result.stderr, "systemd units runewarp-endpoint.service, runewarp-relay.service, expected none")
  end

  def rewrite_archive_licenses(out, version, target, licenses)
    path = File.join(out, archive_name(target, version: version))
    entries = tar_entries(path)
    data = ->(name) { entries.find { |entry| entry[:name] == "runewarp-#{version}-#{target}/#{name}" }&.fetch(:data) }
    docs = %w[CHANGELOG.md README.md].to_h { |name| [name, data.(name)] }.merge(licenses)
    units = UNITS.to_h { |unit| [unit, data.("systemd/#{unit}")] }.compact
    File.binwrite(path, Runewarp::ReleaseArchives.archive_bytes(version, target, data.("runewarp"), docs, COMMIT_TIME, units))
    rewrite_manifest(out, version: version)
  end

  # The macOS tarball carries the license files too, so every published tarball is checked.
  def test_verify_published_packages_checks_the_license_files_of_every_tarball
    out = File.join(@temp_dir, "v040-dist")
    result, = package_v040_release!(out)
    assert(result.success?, result.stderr)
    both = { "LICENSE-APACHE" => "Apache-2.0 License\n", "LICENSE-MIT" => "MIT License\n" }
    target = "aarch64-apple-darwin"
    verify_release = -> { verify_published_tag("v#{V040}", "--target", "x86_64-unknown-linux-gnu", env: fake_gh_release(out)) }

    accepted = verify_release.()
    assert(accepted.success?, accepted.stderr)

    {
      { "LICENSE" => "Apache-2.0 License\n" } => "license files LICENSE, expected LICENSE-APACHE, LICENSE-MIT",
      both.except("LICENSE-MIT") => "license files LICENSE-APACHE, expected LICENSE-APACHE, LICENSE-MIT",
      both.merge("LICENSE-MIT" => "Other\n") => "LICENSE-MIT differs from the release source"
    }.each do |licenses, message|
      rewrite_archive_licenses(out, V040, target, licenses)

      rejected = verify_release.()
      refute(rejected.success?)
      assert_includes(rejected.stderr, "#{archive_name(target, version: V040)}: #{message}")
    end
  end

  def test_verify_published_packages_rejects_both_license_files_in_an_older_release
    install_fake_release_download
    out = package!(File.join(@temp_dir, "dist"))
    rewrite_archive_licenses(out, VERSION, "x86_64-unknown-linux-gnu", { "LICENSE-APACHE" => "Apache-2.0 License\n", "LICENSE-MIT" => "MIT License\n" })

    result = verify_published(out)
    refute(result.success?)
    assert_includes(result.stderr, "license files LICENSE-APACHE, LICENSE-MIT, expected LICENSE")
  end

  def test_verify_published_packages_rejects_a_unit_at_another_path_in_a_tarball
    install_fake_release_download
    out = package!(File.join(@temp_dir, "dist"))
    units = source_units
    units["nested/runewarp-relay.service"] = units.delete("runewarp-relay.service")
    rewrite_archive_units(out, "x86_64-unknown-linux-gnu", units)

    result = verify_published(out)
    refute(result.success?)
    assert_includes(result.stderr, "systemd units nested/runewarp-relay.service, runewarp-endpoint.service, expected")
  end

  def test_verify_published_packages_rejects_a_changed_unit_in_a_tarball
    install_fake_release_download
    out = package!(File.join(@temp_dir, "dist"))
    rewrite_archive_units(out, "x86_64-unknown-linux-gnu", source_units.merge("runewarp-relay.service" => "[Service]\nUser=root\n"))

    result = verify_published(out)
    refute(result.success?)
    assert_includes(result.stderr, "systemd/runewarp-relay.service differs from the release source")
  end
end

class ReleaseArchiveReuseTest < Minitest::Test
  REPOSITORY = "runewarp/runewarp"
  TAG = "v0.3.0"
  COMMIT = "1234567890abcdef1234567890abcdef12345678"

  def artifact(id:, run_id:, expired: false, name: "release-archives-#{TAG}")
    { "id" => id, "name" => name, "expired" => expired, "digest" => "sha256:#{'a' * 64}", "workflow_run" => { "id" => run_id, "head_sha" => COMMIT } }
  end

  def release_run(id:, path: ".github/workflows/release.yml", event: "push", head_branch: TAG, head_sha: COMMIT, repository: REPOSITORY)
    {
      "id" => id, "path" => path, "event" => event, "head_branch" => head_branch, "head_sha" => head_sha,
      "repository" => { "full_name" => repository }, "head_repository" => { "full_name" => repository }
    }
  end

  def with_github_api(artifacts: [], runs: [])
    helper_singleton = Runewarp::WorkflowHelpers.singleton_class
    original_fetch_json = helper_singleton.instance_method(:fetch_json)
    requests = []

    helper_singleton.define_method(:fetch_json) do |uri, _request, _label|
      requests << uri.to_s
      case uri.path
      when %r{/actions/artifacts\z}
        { "artifacts" => artifacts }
      when %r{/actions/runs/(\d+)\z}
        run_id = Regexp.last_match(1).to_i
        runs.find { |run| run["id"] == run_id } || flunk("unexpected run lookup #{run_id}")
      else
        flunk("unexpected GitHub API request #{uri}")
      end
    end

    Dir.mktmpdir do |dir|
      output = File.join(dir, "github-output")
      File.write(output, "")
      yield output, requests
    end
  ensure
    helper_singleton.define_method(:fetch_json, original_fetch_json)
  end

  def resolve!(output, workflow_mode: "candidate")
    Runewarp::ReleaseArchives.resolve_reuse!(
      repository: REPOSITORY, tag: TAG, commit: COMMIT, workflow_mode: workflow_mode,
      token: "test-token", github_output: output
    )
  end

  def outputs(path)
    File.readlines(path, chomp: true).to_h { |line| line.split("=", 2) }
  end

  def test_rehearsal_builds_fresh_archives_under_its_own_name_without_lookups
    with_github_api do |output, requests|
      capture_io { resolve!(output, workflow_mode: "rehearsal") }

      assert_equal({ "bundle_name" => "rehearsal-archives-#{TAG}", "reuse_run_id" => "", "reuse_artifact_id" => "" }, outputs(output))
      assert_empty(requests)
    end
  end

  def test_first_tag_run_builds_fresh_archives
    with_github_api do |output, requests|
      capture_io { resolve!(output) }

      assert_equal({ "bundle_name" => "release-archives-#{TAG}", "reuse_run_id" => "", "reuse_artifact_id" => "" }, outputs(output))
      assert_includes(requests.first, "name=release-archives-#{TAG}")
    end
  end

  def test_a_rerun_reuses_the_first_verified_archives_of_the_tag_run
    artifacts = [artifact(id: 902, run_id: 77), artifact(id: 901, run_id: 77)]
    with_github_api(artifacts: artifacts, runs: [release_run(id: 77)]) do |output, _requests|
      capture_io { resolve!(output) }

      assert_equal({ "bundle_name" => "release-archives-#{TAG}", "reuse_run_id" => "77", "reuse_artifact_id" => "901" }, outputs(output))
    end
  end

  def test_expired_archives_fail_instead_of_rebuilding
    with_github_api(artifacts: [artifact(id: 901, run_id: 77, expired: true)], runs: [release_run(id: 77)]) do |output, _requests|
      error = assert_raises(Runewarp::Error) { capture_io { resolve!(output) } }

      assert_includes(error.message, "expired")
      assert_includes(error.message, "cut a new release tag")
    end
  end

  def with_run_artifacts(artifacts)
    helper_singleton = Runewarp::WorkflowHelpers.singleton_class
    original_fetch_json = helper_singleton.instance_method(:fetch_json)
    requests = []
    helper_singleton.define_method(:fetch_json) do |uri, _request, _label|
      requests << uri.to_s
      flunk("unexpected GitHub API request #{uri}") unless uri.path.end_with?("/actions/runs/88/artifacts")

      { "artifacts" => artifacts }
    end

    Dir.mktmpdir do |dir|
      output = File.join(dir, "github-output")
      File.write(output, "")
      yield output, requests
    end
  ensure
    helper_singleton.define_method(:fetch_json, original_fetch_json)
  end

  def current_bundle!(output, reuse_run_id: "", reuse_artifact_id: "")
    Runewarp::ReleaseArchives.current_bundle!(
      repository: REPOSITORY, run_id: "88", name: "release-archives-#{TAG}", reuse_run_id: reuse_run_id,
      reuse_artifact_id: reuse_artifact_id, token: "test-token", github_output: output
    )
  end

  def test_verify_uses_the_gate_reuse_decision_when_there_is_one
    with_run_artifacts([]) do |output, requests|
      capture_io { current_bundle!(output, reuse_run_id: "77", reuse_artifact_id: "901") }

      assert_equal({ "run_id" => "77", "artifact_id" => "901" }, outputs(output))
      assert_empty(requests)
    end
  end

  # Regression: a verify job interrupted after its upload kept the gate's empty reuse
  # decision on rerun, repackaged, and could never upload under the same name again.
  def test_a_rerun_verify_job_reuses_the_bundle_its_earlier_attempt_uploaded
    with_run_artifacts([artifact(id: 905, run_id: 88)]) do |output, requests|
      capture_io { current_bundle!(output) }

      assert_equal({ "run_id" => "88", "artifact_id" => "905" }, outputs(output))
      assert_includes(requests.first, "name=release-archives-#{TAG}")
    end
  end

  def test_a_first_verify_attempt_packages_fresh_archives
    with_run_artifacts([]) do |output, _requests|
      capture_io { current_bundle!(output) }

      assert_equal({ "run_id" => "", "artifact_id" => "" }, outputs(output))
    end
  end

  def test_archives_from_other_workflows_events_refs_or_forks_are_ignored
    artifacts = [
      artifact(id: 801, run_id: 61), artifact(id: 802, run_id: 62), artifact(id: 803, run_id: 63),
      artifact(id: 804, run_id: 64), artifact(id: 805, run_id: 65), artifact(id: 806, run_id: 66, name: "release-archives-v0.3.1")
    ]
    runs = [
      release_run(id: 61, path: ".github/workflows/archive-check.yml"),
      release_run(id: 62, event: "workflow_dispatch", head_branch: "main"),
      release_run(id: 63, head_branch: "v0.3.1"),
      release_run(id: 64, head_sha: "f" * 40),
      release_run(id: 65, repository: "someone/runewarp"),
      release_run(id: 66)
    ]
    with_github_api(artifacts: artifacts, runs: runs) do |output, _requests|
      capture_io { resolve!(output) }

      assert_equal("", outputs(output).fetch("reuse_artifact_id"))
    end
  end
end
