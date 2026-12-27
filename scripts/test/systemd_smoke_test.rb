# frozen_string_literal: true

require_relative "support/test_helper"
require_relative "../lib/runewarp"

# The live systemd run needs privileged Docker and real packages, so CI runs it for real.
# These tests pin what it asks Docker to do and what the in-container script checks.
class SystemdSmokeTest < Minitest::Test
  VERSION = "0.3.0"
  TARGET = "x86_64-unknown-linux-gnu"

  def setup
    @temp_dir = Dir.mktmpdir("systemd-smoke-test")
    @bin_dir = File.join(@temp_dir, "bin")
    @dist = File.join(@temp_dir, "dist")
    @source = File.join(@temp_dir, "source")
    @log = File.join(@temp_dir, "docker.log")
    FileUtils.mkdir_p([@bin_dir, @dist, File.join(@source, "packaging", "systemd")])
    File.write(File.join(@source, "Cargo.toml"), "[package]\nname = \"runewarp\"\nversion = \"#{VERSION}\"\n")
    File.write(File.join(@source, "LICENSE"), "Apache-2.0 License\n")
    %w[runewarp-endpoint.service runewarp-relay.service].each do |unit|
      FileUtils.cp(File.join(REPO_ROOT, "packaging", "systemd", unit), File.join(@source, "packaging", "systemd", unit))
    end
    File.write(File.join(@dist, "runewarp_#{VERSION}_amd64.deb"), "deb")
    File.write(File.join(@dist, "runewarp-#{VERSION}-1.x86_64.rpm"), "rpm")
    File.write(File.join(@bin_dir, "docker"), <<~'RUBY')
      #!/usr/bin/env ruby
      log = ENV.fetch("FAKE_DOCKER_LOG")
      stdin = ARGV[0] == "build" ? $stdin.read.gsub("\n", " ") : ""
      File.open(log, "a") { |file| file.puts([ARGV.join(" "), stdin].reject(&:empty?).join(" <<< ")) }
      if ARGV[0] == "cp" && ARGV[1].end_with?(".sh")
        File.write("#{log}.script", File.read(ARGV[1]))
      elsif ARGV[0] == "exec" && ARGV.include?("is-system-running")
        # One state per call from FAKE_SYSTEMD_STATES, repeating the last.
        states = ENV.fetch("FAKE_SYSTEMD_STATES", "degraded").split(",", -1)
        calls = File.exist?("#{log}.boot") ? File.read("#{log}.boot").to_i : 0
        File.write("#{log}.boot", calls + 1)
        puts states.fetch(calls, states.last)
      elsif ARGV[0] == "logs"
        puts "Failed to mount cgroup at /sys/fs/cgroup/systemd"
      elsif ARGV[0] == "inspect"
        puts "exited 255"
      elsif ARGV[0] == "exec" && ARGV.include?("/opt/runewarp/result")
        puts ENV.fetch("FAKE_RESULT", "passed")
      elsif ARGV[0] == "exec" && ARGV.include?("sh")
        puts "==> live output"
      end
    RUBY
    File.chmod(0o755, File.join(@bin_dir, "docker"))
  end

  def teardown
    FileUtils.rm_rf(@temp_dir)
  end

  def smoke(env: {}, images: [])
    image_args = images.flat_map { |image| ["--image", image] }
    run_command(
      ruby_script("scripts", "release-archives"), "smoke-systemd",
      "--dir", @dist, "--repo-root", @source, "--target", TARGET, "--version", VERSION, *image_args,
      env: { "PATH" => "#{@bin_dir}:#{ENV.fetch('PATH')}", "FAKE_DOCKER_LOG" => @log, "RUNEWARP_SYSTEMD_BOOT_TIMEOUT" => "2" }.merge(env)
    )
  end

  def calls
    File.readlines(@log, chomp: true)
  end

  def test_runs_each_package_under_a_booted_privileged_systemd_and_cleans_up
    result = smoke

    assert(result.success?, result.stderr)
    assert_includes(result.stderr, "done: #{TARGET} systemd units pass the live test in 2 distro images")
    builds = calls.select { |call| call.start_with?("build ") }
    assert_equal(2, builds.length)
    assert(builds.any? { |call| call.include?("FROM debian:11") && call.include?("archive.debian.org") })
    assert(builds.any? { |call| call.include?("FROM fedora:latest") })
    assert(builds.all? { |call| call.include?("mount --make-rshared / && exec") })

    runs = calls.select { |call| call.start_with?("run ") }
    assert_equal(2, runs.length)
    assert(runs.all? { |call| call.include?("--privileged") && call.include?("--cgroupns=private") })
    refute(calls.any? { |call| call.include?(" -v ") || call.include?("--volume") }, "remote Docker hosts have no bind mounts")
    assert(calls.any? { |call| call.start_with?("cp #{@dist}/runewarp_#{VERSION}_amd64.deb ") })
    assert(calls.any? { |call| call.start_with?("cp #{@dist}/runewarp-#{VERSION}-1.x86_64.rpm ") })
    assert_equal(2, calls.count { |call| call.start_with?("rm --force runewarp-systemd-smoke-") })
    assert_includes(result.stderr, "    ==> live output")

    script = File.read("#{@log}.script")
    assert_includes(script, "LoadCredential=binding.json:/etc/runewarp/binding.json")
    assert_includes(script, "RuntimeDirectory=runewarp-endpoint")
    assert_includes(script, "RuntimeDirectoryMode=0700")
    refute_match(%r{^ExecStartPre=.*/run/credentials/}, script)
    assert_includes(
      script,
      "ExecStart=\nExecStart=/bin/sh -ec '/usr/bin/install -m 0400 /run/credentials/runewarp-endpoint.service/binding.json /run/runewarp-endpoint/binding.json && exec /usr/bin/runewarp run -c /etc/runewarp/config.toml'"
    )
    assert_includes(script, 'identity-key = "/run/credentials/runewarp-endpoint.service/identity.key"')
    assert_includes(script, 'installation-binding = "/run/runewarp-endpoint/binding.json"')
    refute_includes(script, "/run/runewarp-endpoint/identity.key")
    assert_includes(script, 'systemctl restart runewarp-endpoint.service || fail "enrolled runewarp-endpoint failed to restart"')
    assert_includes(script, 'systemctl restart runewarp-endpoint.service || fail "recovered runewarp-endpoint failed to restart"')
    assert_includes(script, "_SYSTEMD_INVOCATION_ID=")
    assert_includes(script, "--after-cursor=")
    assert_includes(script, "managed session waiting: role=endpoint")
    assert_includes(script, "managed session reconnecting: role=endpoint")
    assert_includes(script, "does not match enrolled installation binding")
  end

  def test_enrolled_drop_in_matches_service_manager_guide_and_has_valid_shell_syntax
    guide = File.read(File.join(REPO_ROOT, "docs", "service-manager.md"))
    enrolled_section = guide.split(/^### Enrolled Endpoint$/, 2).fetch(1).split(/^### /, 2).fetch(0)
    ini_match = enrolled_section.match(/```ini\n(.*?)\n\s*```/m)
    refute_nil(ini_match, "Enrolled Endpoint section must include a systemd drop-in block")
    guide_drop_in = ini_match[1].lines.map(&:strip).join("\n")

    refute_match(%r{^ExecStartPre=.*/run/credentials/}, guide_drop_in)
    assert_includes(
      guide_drop_in,
      "ExecStart=\nExecStart=/bin/sh -ec '/usr/bin/install -m 0400 /run/credentials/runewarp-endpoint.service/binding.json /run/runewarp-endpoint/binding.json && exec /usr/bin/runewarp run -c /etc/runewarp/config.toml'"
    )

    { deb: "fixture.deb", rpm: "fixture.rpm" }.each do |format, package|
      script = Runewarp::SystemdSmoke.shell_script(format, package)
      refute_match(%r{^ExecStartPre=.*/run/credentials/}, script)
      assert_includes(script, guide_drop_in, "#{format} smoke script must match docs/service-manager.md enrolled drop-in")

      script_path = File.join(@temp_dir, "smoke-#{format}.sh")
      File.write(script_path, script)
      syntax = run_command("sh", "-n", script_path)
      assert(syntax.success?, "#{format} generated smoke script failed sh -n: #{syntax.stderr}")
    end
  end

  def test_a_failed_run_fails_and_still_removes_the_container
    result = smoke(env: { "FAKE_RESULT" => "" }, images: ["fedora:latest"])

    refute(result.success?)
    assert_includes(result.stderr, "fedora:latest: live systemd test failed")
    assert(calls.any? { |call| call.start_with?("rm --force runewarp-systemd-smoke-") })
  end

  # systemd's bus may not exist yet right after `docker run`, so an empty answer is retried.
  def test_boot_is_retried_until_systemd_answers
    result = smoke(env: { "FAKE_SYSTEMD_STATES" => ",,running" }, images: ["fedora:latest"])

    assert(result.success?, result.stderr)
    assert_equal(3, calls.count { |call| call.include?("is-system-running") })
  end

  def test_a_container_that_never_boots_fails_with_its_state_and_log
    result = smoke(env: { "FAKE_SYSTEMD_STATES" => "starting" }, images: ["debian:11"])

    refute(result.success?)
    assert_includes(result.stderr, "systemd did not finish booting (state \"starting\", container exited 255)")
    assert_includes(result.stderr, "    Failed to mount cgroup at /sys/fs/cgroup/systemd")
    assert(calls.any? { |call| call.start_with?("rm --force runewarp-systemd-smoke-") })
  end

  def test_a_unit_less_release_source_skips_without_docker
    FileUtils.rm_rf(File.join(@source, "packaging", "systemd"))
    result = smoke

    assert(result.success?, result.stderr)
    assert_includes(result.stderr, "ships no systemd units")
    refute(File.exist?(@log))
  end
end
