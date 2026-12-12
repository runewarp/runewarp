# frozen_string_literal: true

require "json"
require_relative "support/test_helper"
require_relative "../lib/runewarp"

# The live `brew services` run needs macOS launchd and an installed formula, so CI runs it
# for real on macos-26. These tests drive the smoke against a fake `brew` and `runewarp` and
# check what an operator would see: files at the default paths, the service started and
# stopped, and nothing left behind.
class HomebrewServiceSmokeTest < Minitest::Test
  FORMULA = "runewarp/candidate/runewarp"

  def setup
    @temp_dir = Dir.mktmpdir("homebrew-service-smoke-test")
    @home = File.join(@temp_dir, "home")
    @prefix = File.join(@temp_dir, "prefix")
    @bin_dir = File.join(@temp_dir, "bin")
    @brew_log = File.join(@temp_dir, "brew.log")
    FileUtils.mkdir_p([@home, @bin_dir, File.join(@prefix, "bin"), File.join(@prefix, "var", "log")])
    @service_log = File.join(@prefix, "var", "log", "runewarp.log")
    File.write(@service_log, "older run\nendpoint Service: Catch-all -> tcp://127.0.0.1:9 (passthrough)\ngraceful shutdown started\n")

    write_executable(File.join(@prefix, "bin", "runewarp"), <<~'RUBY')
      #!/usr/bin/env ruby
      require "fileutils"
      abort "unexpected runewarp #{ARGV.join(' ')}" unless ARGV == %w[identity init]
      data = ENV["XDG_DATA_HOME"] || File.join(ENV.fetch("HOME"), ".local", "share")
      key = ENV["RUNEWARP_IDENTITY_KEY"] || File.join(data, "runewarp", "identity.key")
      FileUtils.mkdir_p(File.dirname(key))
      File.write(key, "key-#{Process.pid}")
      puts "Endpoint identity initialized: rw1test"
    RUBY

    # One fake launchd service. FAKE_BREW_MODE picks how the Endpoint behaves:
    # `ok` logs and stops, `silent` never logs, `stuck` ignores stop, `lingering` stops the
    # process but leaves the KeepAlive job loaded and registered between launches, `newkey`
    # creates its own identity key elsewhere, and `hang` never answers `services info`.
    write_executable(File.join(@bin_dir, "brew"), <<~'RUBY')
      #!/usr/bin/env ruby
      require "json"
      prefix = ENV.fetch("FAKE_BREW_PREFIX")
      state = "#{ENV.fetch('FAKE_BREW_LOG')}.running"
      log = File.join(prefix, "var", "log", "runewarp.log")
      mode = ENV.fetch("FAKE_BREW_MODE", "ok")
      config = File.join(ENV.fetch("HOME"), ".config", "runewarp", "config.toml")
      File.open(ENV.fetch("FAKE_BREW_LOG"), "a") { |file| file.puts(ARGV.join(" ")) }
      case ARGV
      in ["--prefix"]
        puts prefix
      in ["services", "start", _]
        File.open(ENV.fetch("FAKE_BREW_LOG"), "a") { |file| file.puts("config at start: #{File.read(config).lines.first.strip}") }
        File.write(state, "1")
        File.open(log, "a") do |file|
          file.puts("endpoint identity key created at /elsewhere/identity.key: rw1other") if mode == "newkey"
          file.puts("endpoint Service: Catch-all -> tcp://127.0.0.1:9 (passthrough)")
        end unless mode == "silent"
      in ["services", "stop", _]
        unless mode == "stuck"
          File.delete(state) if File.exist?(state)
          File.write("#{state}.loaded", "1") if mode == "lingering"
          File.open(log, "a") { |file| file.puts("endpoint instance graceful shutdown started") }
        end
      in ["services", "info", _, "--json"]
        sleep(60) if mode == "hang"
        running = File.exist?(state)
        loaded = running || File.exist?("#{state}.loaded")
        puts JSON.generate([{ "name" => "runewarp", "running" => running, "loaded" => loaded, "registered" => loaded, "pid" => running ? 4242 : nil,
                              "log_path" => log, "error_log_path" => log }])
      end
    RUBY
  end

  def teardown
    FileUtils.rm_rf(@temp_dir)
  end

  def write_executable(path, body)
    File.write(path, body)
    File.chmod(0o755, path)
  end

  def smoke(mode: "ok", env: {})
    run_command(
      ruby_script("scripts", "smoke-homebrew-service"), "--formula", FORMULA,
      env: {
        "PATH" => "#{@bin_dir}:#{ENV.fetch('PATH')}",
        "HOME" => @home,
        "XDG_CONFIG_HOME" => nil,
        "XDG_DATA_HOME" => nil,
        "FAKE_BREW_PREFIX" => @prefix,
        "FAKE_BREW_LOG" => @brew_log,
        "FAKE_BREW_MODE" => mode,
        "RUNEWARP_HOMEBREW_SERVICE_TIMEOUT" => "2"
      }.merge(env)
    )
  end

  def brew_calls
    File.exist?(@brew_log) ? File.readlines(@brew_log, chomp: true) : []
  end

  def default_config = File.join(@home, ".config", "runewarp", "config.toml")
  def default_identity = File.join(@home, ".local", "share", "runewarp", "identity.key")

  def test_starts_the_endpoint_from_default_paths_logs_and_stops_then_cleans_up
    result = smoke

    assert(result.success?, result.stderr)
    calls = brew_calls
    start = calls.index("services start #{FORMULA}")
    stop = calls.index("services stop #{FORMULA}")
    refute_nil(start, calls.inspect)
    refute_nil(stop, calls.inspect)
    assert_operator(start, :<, stop)
    assert_includes(calls, "config at start: relays = [\"relay.invalid\"]")
    assert_includes(result.stderr, "done: the Homebrew Endpoint service starts, logs to #{@service_log} and stops")
    refute_path_exists(default_config)
    refute_path_exists(default_identity)
  end

  def test_provisions_with_the_paths_launchd_sees_even_when_the_shell_sets_xdg_variables
    shell_data = File.join(@temp_dir, "shell-data")
    shell_key = File.join(@temp_dir, "shell-identity.key")
    result = smoke(env: { "XDG_DATA_HOME" => shell_data, "XDG_CONFIG_HOME" => File.join(@temp_dir, "shell-config"), "RUNEWARP_IDENTITY_KEY" => shell_key })

    assert(result.success?, result.stderr)
    refute_path_exists(File.join(shell_data, "runewarp", "identity.key"))
    refute_path_exists(shell_key)
    assert_includes(result.stderr, "Identity key: #{default_identity}")
  end

  def test_refuses_to_touch_an_existing_config_or_identity
    [default_config, default_identity].each do |path|
      FileUtils.mkdir_p(File.dirname(path))
      File.write(path, "operator file")

      result = smoke

      refute(result.success?)
      assert_includes(result.stderr, "#{path} already exists")
      assert_equal("operator file", File.read(path))
      refute(brew_calls.any? { |call| call.start_with?("services") }, brew_calls.inspect)
      File.delete(path)
    end
  end

  def test_fails_and_cleans_up_when_the_endpoint_never_logs_this_run
    result = smoke(mode: "silent")

    refute(result.success?)
    assert_includes(result.stderr, "the Endpoint did not log its fixture Service to #{@service_log}")
    assert_includes(brew_calls, "services stop #{FORMULA}")
    refute_path_exists(default_config)
    refute_path_exists(default_identity)
  end

  def test_fails_when_the_service_creates_its_own_identity_instead_of_the_provisioned_one
    result = smoke(mode: "newkey")

    refute(result.success?)
    assert_includes(result.stderr, "the Endpoint created its own identity key instead of using #{default_identity}")
    assert_includes(brew_calls, "services stop #{FORMULA}")
  end

  def test_gives_up_on_a_brew_command_that_hangs
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    result = smoke(mode: "hang")

    refute(result.success?)
    assert_includes(result.stderr, "brew services info #{FORMULA} --json timed out after 2s")
    assert_operator(Process.clock_gettime(Process::CLOCK_MONOTONIC) - started, :<, 30)
    refute_path_exists(default_config)
  end

  def test_fails_when_the_job_stays_loaded_after_stop
    result = smoke(mode: "lingering")

    refute(result.success?)
    assert_includes(result.stderr, "the Homebrew service is still running after brew services stop")
  end

  def test_refuses_a_dangling_config_symlink_and_leaves_it_alone
    target = File.join(@temp_dir, "operator-config.toml")
    FileUtils.mkdir_p(File.dirname(default_config))
    File.symlink(target, default_config)

    result = smoke

    refute(result.success?)
    assert_includes(result.stderr, "#{default_config} already exists")
    assert(File.symlink?(default_config))
    refute_path_exists(target)
  end

  def test_fails_when_the_service_keeps_running_after_stop
    result = smoke(mode: "stuck")

    refute(result.success?)
    assert_includes(result.stderr, "the Homebrew service is still running after brew services stop")
    refute_path_exists(default_config)
  end
end
