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
        puts ENV.fetch("FAKE_SYSTEMD_STATE", "degraded")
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
      env: { "PATH" => "#{@bin_dir}:#{ENV.fetch('PATH')}", "FAKE_DOCKER_LOG" => @log }.merge(env)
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
      "curl -fsS -k --max-time 5 https://app.test/",
      "cmp -s /run/credentials/runewarp-endpoint.service/identity.key /etc/runewarp/identity.key",
      "systemctl restart runewarp-relay.service runewarp-endpoint.service",
      "systemctl show -p Result --value",
      "systemctl disable runewarp-endpoint.service runewarp-relay.service",
      "apt-get remove -y -qq runewarp",
      "printf 'passed\\n' > /opt/runewarp/result"
    ].each { |fragment| assert_includes(script, fragment) }
    assert_operator(script.index("systemctl disable"), :<, script.index("apt-get remove"))
  end

  def test_a_failed_run_fails_and_still_removes_the_container
    result = smoke(env: { "FAKE_RESULT" => "" }, images: ["fedora:latest"])

    refute(result.success?)
    assert_includes(result.stderr, "fedora:latest: live systemd test failed")
    assert(calls.any? { |call| call.start_with?("rm --force runewarp-systemd-smoke-") })
  end

  def test_a_container_that_never_boots_fails
    result = smoke(env: { "FAKE_SYSTEMD_STATE" => "starting" }, images: ["debian:11"])

    refute(result.success?)
    assert_includes(result.stderr, "systemd did not finish booting")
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
