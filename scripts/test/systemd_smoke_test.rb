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
  end

  def test_the_in_container_script_follows_the_documented_flow
    assert(smoke(images: ["debian:11"]).success?)
    script = File.read("#{@log}.script")

    [
      "apt-get install -y -qq /opt/runewarp/runewarp_#{VERSION}_amd64.deb",
      "= disabled || fail",
      "systemd-analyze verify /usr/lib/systemd/system/runewarp-endpoint.service /usr/lib/systemd/system/runewarp-relay.service",
      "runewarp identity init --identity-key /etc/runewarp/identity.key",
      "runewarp identity show --identity-key /etc/runewarp/identity.key",
      "runewarp relay cert --hostname relay.test",
      "LoadCredential=relay.key:/etc/runewarp/relay.key",
      "identity-key = \"/run/credentials/runewarp-endpoint.service/identity.key\"",
      "systemctl enable --now runewarp-endpoint.service",
      "curl -fsS -k --max-time 5 \"https://$host/\"",
      "cmp -s /run/credentials/runewarp-endpoint.service/identity.key /etc/runewarp/identity.key",
      "systemctl reload runewarp-relay.service",
      "reload_applied relay",
      "systemctl reload runewarp-endpoint.service",
      "reload_applied endpoint",
      "$1 config reload: outcome=applied",
      "proxy reload.test",
      "systemctl restart runewarp-relay.service runewarp-endpoint.service",
      "systemctl show -p Result --value",
      "systemctl disable runewarp-endpoint.service runewarp-relay.service",
      "apt-get remove -y -qq runewarp",
      "printf 'passed\\n' > /opt/runewarp/result"
    ].each { |fragment| assert_includes(script, fragment) }
    assert_operator(script.index("systemctl disable"), :<, script.index("apt-get remove"))
  end

  # Minimal Debian has no /bin/kill, so both units use the shell builtin.
  def test_both_units_reload_with_sighup
    %w[runewarp-relay.service runewarp-endpoint.service].each do |name|
      unit = File.read(File.join(REPO_ROOT, "packaging", "systemd", name))
      assert_includes(unit, "\nExecReload=/bin/sh -c 'kill -HUP $MAINPID'\n", name)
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
