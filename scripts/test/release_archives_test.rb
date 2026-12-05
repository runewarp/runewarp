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
    File.write(File.join(@source, "Cargo.toml"), "[package]\nname = \"runewarp\"\nversion = \"#{version}\"\n")
    File.write(File.join(@source, "Cargo.lock"), "# lockfile for #{version}\n")
    File.write(File.join(@source, "LICENSE"), "MIT License\n")
    File.write(File.join(@source, "README.md"), "# Runewarp — ingress\n")
    File.write(File.join(@source, "CHANGELOG.md"), "# Changelog\n")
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
      machine = ENV.fetch("FAKE_MACHINE_#{target.tr('-', '_')}", target.start_with?("x86_64") ? "Advanced Micro Devices X86-64" : "AArch64")
      interpreter = ENV.fetch("FAKE_INTERPRETER", target.start_with?("x86_64") ? "/lib64/ld-linux-x86-64.so.2" : "/lib/ld-linux-aarch64.so.1")
      glibc = ENV.fetch("FAKE_GLIBC", "2.31")
      needed = ENV.fetch("FAKE_NEEDED", "libgcc_s.so.1 libpthread.so.0 libm.so.6 libdl.so.2 libc.so.6").split
      puts "ELF Header:"
      puts "  Class:                             ELF64"
      puts "  Machine:                           #{machine}"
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
      File.open(ENV.fetch("FAKE_DOCKER_LOG"), "a") { |log| log.puts(ARGV.join(" ")) }
      # docker run --rm -v HOST:/opt/runewarp:ro IMAGE /opt/runewarp/runewarp ARG
      host_dir = ARGV[ARGV.index("-v") + 1].split(":").first
      exit 1 if ARGV[-3] == ENV["FAKE_DOCKER_FAIL_IMAGE"]
      exec(File.join(host_dir, File.basename(ARGV[-2])), ARGV[-1])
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

  def archive_name(target)
    "runewarp-#{VERSION}-#{target}.tar.gz"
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

  def test_package_writes_one_archive_per_target_and_a_sha256sum_manifest
    out = package!(File.join(@temp_dir, "dist"))

    expected = TARGETS.map { |target| archive_name(target) } + ["runewarp-#{VERSION}-sha256sums.txt"]
    assert_equal(expected.sort, Dir.children(out).sort)
    manifest = File.read(File.join(out, "runewarp-#{VERSION}-sha256sums.txt"))
    expected_manifest = TARGETS.map { |target| "#{Digest::SHA256.file(File.join(out, archive_name(target))).hexdigest}  #{archive_name(target)}\n" }.join
    assert_equal(expected_manifest, manifest)

    if Runewarp::Core.command_available?("sha256sum")
      check = run_command("sha256sum", "-c", "runewarp-#{VERSION}-sha256sums.txt", chdir: out)
      assert(check.success?, check.stderr)
    end
  end

  def test_package_is_deterministic_for_one_binary
    binaries = write_binaries(File.join(@temp_dir, "binaries"))
    first = package!(File.join(@temp_dir, "first"), binaries: binaries)
    Dir.glob(File.join(binaries, "**", "*")).each { |path| File.utime(Time.now, Time.now, path) }
    File.chmod(0o700, *Dir.glob(File.join(binaries, "*", "runewarp")))
    second = package!(File.join(@temp_dir, "second"), binaries: binaries)

    Dir.children(first).each do |name|
      assert_equal(File.binread(File.join(first, name)), File.binread(File.join(second, name)), "#{name} differs between packagings")
    end
  end

  def test_archive_holds_one_versioned_directory_with_the_binary_and_docs
    out = package!(File.join(@temp_dir, "dist"))
    target = "x86_64-unknown-linux-gnu"
    root = "runewarp-#{VERSION}-#{target}"
    entries = tar_entries(File.join(out, archive_name(target)))

    assert_equal(["#{root}/", "#{root}/CHANGELOG.md", "#{root}/LICENSE", "#{root}/README.md", "#{root}/runewarp"], entries.map { |entry| entry[:name] })
    assert_equal([0o755, 0o644, 0o644, 0o644, 0o755], entries.map { |entry| entry[:mode] })
    assert(entries.all? { |entry| entry[:uid].zero? && entry[:gid].zero? && entry[:mtime] == COMMIT_TIME })
    assert_equal("MIT License\n", entries.find { |entry| entry[:name].end_with?("/LICENSE") }[:data])
    assert_equal(fake_binary(target), entries.last[:data])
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

  def test_verify_requires_exactly_the_three_archives_and_the_manifest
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

  def rewrite_manifest(out)
    manifest = TARGETS.map { |target| "#{Digest::SHA256.file(File.join(out, archive_name(target))).hexdigest}  #{archive_name(target)}\n" }.join
    File.write(File.join(out, "runewarp-#{VERSION}-sha256sums.txt"), manifest)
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

  def test_smoke_images_fails_when_a_distro_cannot_run_the_binary
    log = File.join(@temp_dir, "docker.log")
    binary = single_binary("x86_64-unknown-linux-gnu")
    result = release_archives("smoke-images", "--binary", binary, "--version", VERSION, "--commit", @commit, env: { "FAKE_DOCKER_LOG" => log, "FAKE_DOCKER_FAIL_IMAGE" => "debian:11" })

    refute(result.success?)
    assert_includes(result.stderr, "debian:11")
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

  def resolve!(output, workflow_mode: "publish", event_name: "push")
    Runewarp::ReleaseArchives.resolve_reuse!(
      repository: REPOSITORY, tag: TAG, commit: COMMIT, workflow_mode: workflow_mode,
      event_name: event_name, token: "test-token", github_output: output
    )
  end

  def outputs(path)
    File.readlines(path, chomp: true).to_h { |line| line.split("=", 2) }
  end

  def test_rehearsal_builds_fresh_archives_under_its_own_name_without_lookups
    with_github_api do |output, requests|
      capture_io { resolve!(output, workflow_mode: "rehearsal", event_name: "workflow_dispatch") }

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

  def test_a_dispatch_publish_reuses_the_tag_run_archives
    with_github_api(artifacts: [artifact(id: 901, run_id: 77)], runs: [release_run(id: 77)]) do |output, _requests|
      capture_io { resolve!(output, event_name: "workflow_dispatch") }

      assert_equal("901", outputs(output).fetch("reuse_artifact_id"))
    end
  end

  def test_a_dispatch_publish_without_tag_run_archives_fails
    with_github_api do |output, _requests|
      error = assert_raises(Runewarp::Error) { capture_io { resolve!(output, event_name: "workflow_dispatch") } }

      assert_includes(error.message, "no verified archives from the #{TAG} tag run are listed")
      # Purged expired artifacts vanish from the listing, after the 30-day rerun window.
      assert_includes(error.message, "cut a new release tag")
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
