# frozen_string_literal: true

require_relative "support/test_helper"
require_relative "../lib/runewarp"

# The live Tunnel needs Docker and a real release binary, so CI runs it for real. These tests
# pin what it asks Docker to do and what the in-container script checks.
class TunnelSmokeTest < Minitest::Test
  TARGET = "x86_64-unknown-linux-musl"

  def setup
    @temp_dir = Dir.mktmpdir("tunnel-smoke-test")
    @bin_dir = File.join(@temp_dir, "bin")
    @log = File.join(@temp_dir, "docker.log")
    @binary = File.join(@temp_dir, "release", "runewarp")
    FileUtils.mkdir_p([@bin_dir, File.dirname(@binary)])
    File.write(@binary, "binary")
    File.write(File.join(@bin_dir, "docker"), <<~'RUBY')
      #!/usr/bin/env ruby
      log = ENV.fetch("FAKE_DOCKER_LOG")
      File.open(log, "a") { |file| file.puts(ARGV.join(" ")) }
      if ARGV[0] == "cp" && ARGV[1].end_with?(".sh")
        File.write("#{log}.script", File.read(ARGV[1]))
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

  def smoke(target: TARGET, env: {})
    run_command(
      ruby_script("scripts", "release-archives"), "smoke-tunnel", "--target", target, "--binary", @binary,
      env: { "PATH" => "#{@bin_dir}:#{ENV.fetch('PATH')}", "FAKE_DOCKER_LOG" => @log }.merge(env)
    )
  end

  def calls
    File.readlines(@log, chomp: true)
  end

  def test_runs_the_release_binary_in_alpine_on_the_target_platform_and_cleans_up
    result = smoke

    assert(result.success?, result.stderr)
    assert_includes(result.stderr, "done: #{TARGET} carries a Tunnel between a Relay and an Endpoint on alpine:3.23")
    run = calls.find { |call| call.start_with?("run ") }
    assert_includes(run, "--platform linux/amd64")
    assert_includes(run, "alpine:3.23")
    name = run[/--name (\S+)/, 1]
    assert(calls.any? { |call| call == "cp #{@binary} #{name}:/opt/runewarp/runewarp" }, calls.join("\n"))
    assert_equal("rm --force #{name}", calls.last)
  end

  def test_the_in_container_script_resolves_hostnames_and_proxies_over_the_tunnel
    assert(smoke.success?)
    script = File.read("#{@log}.script")

    assert_includes(script, "127.0.0.1 relay.test app.test")
    assert_includes(script, "./runewarp relay cert --hostname relay.test")
    assert_includes(script, 'relays = ["relay.test"]')
    assert_includes(script, "./runewarp relay -c relay.toml")
    assert_includes(script, "./runewarp run -c config.toml")
    assert_includes(script, "curl -fsS -k --max-time 5 https://app.test/")
    assert_includes(script, "endpoint-identity=$rwid")
    assert(script.rstrip.end_with?("printf 'passed\\n' > /opt/runewarp/result"), "only a complete run may pass")
  end

  def test_a_failed_run_fails_and_still_removes_the_container
    result = smoke(env: { "FAKE_RESULT" => "" })

    refute(result.success?)
    assert_includes(result.stderr, "alpine:3.23: the Tunnel smoke failed")
    assert(calls.last.start_with?("rm --force "))
  end

  # No runner executes AArch32 code, so the armv7 Tunnel runs under qemu-user as a Pi 2's
  # Cortex-A7 in the Raspberry Pi OS root filesystem, which already has curl and Python.
  def test_runs_an_armv7_binary_under_qemu_as_a_pi_2_in_raspberry_pi_os
    result = smoke(target: "armv7-unknown-linux-gnueabihf")

    assert(result.success?, result.stderr)
    assert_includes(result.stderr, "done: armv7-unknown-linux-gnueabihf carries a Tunnel between a Relay and an Endpoint on runewarp-smoke/raspios:bullseye-2024-10-22")
    assert_includes(calls, "image inspect runewarp-smoke/raspios:bullseye-2024-10-22")
    run = calls.find { |call| call.start_with?("run ") }
    assert_includes(run, "--platform linux/arm/v7 --env QEMU_CPU=cortex-a7 runewarp-smoke/raspios:bullseye-2024-10-22 sleep")
    script = File.read("#{@log}.script")
    refute_includes(script, "apk add")
    assert_includes(script, "./runewarp relay cert --hostname app.test --cert-file backend.crt --key-file backend.key")
    assert_includes(script, "python3 -c")
    assert_includes(script, "127.0.0.1 relay.test app.test")
    assert_includes(script, "grep -q 'runewarp tunnel backend'")
    assert(script.rstrip.end_with?("printf 'passed\\n' > /opt/runewarp/result"), "only a complete run may pass")
  end

  def test_a_glibc_target_that_runners_execute_is_refused
    result = smoke(target: "x86_64-unknown-linux-gnu")

    refute(result.success?)
    assert_includes(result.stderr, "x86_64-unknown-linux-gnu: the Tunnel smoke runs static musl and armv7 targets only")
  end
end
