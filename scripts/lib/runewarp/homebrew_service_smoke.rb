# frozen_string_literal: true

require "digest"
require "fileutils"
require "json"
require "open3"

module Runewarp
  # Live test of the Homebrew formula's macOS `service` block: provision an identity and a
  # config at the default paths the way the service-manager guide documents, run
  # `brew services start`, wait for the Endpoint to log its fixture Service, then
  # `brew services stop` and confirm it drained and stopped. It runs on a throwaway CI
  # runner and refuses to touch an existing config or identity.
  module HomebrewServiceSmoke
    module_function

    DEFAULT_TIMEOUT_SECONDS = 60
    # Resolves nowhere, so the Endpoint starts, logs its Service and keeps retrying.
    FIXTURE_CONFIG = <<~TOML
      relays = ["relay.invalid"]

      [[service]]
      backend = "tls://127.0.0.1:9"
    TOML
    STARTED_MARKER = "endpoint Service: Catch-all -> tls://127.0.0.1:9"
    STOPPED_MARKER = "graceful shutdown started"
    # launchd starts user agents with HOME but no XDG variables, so provision without them.
    XDG_VARIABLES = %w[XDG_CONFIG_HOME XDG_DATA_HOME XDG_STATE_HOME].freeze

    def run!(formula:, home: Dir.home, timeout: timeout_seconds)
      Core.section("Live-testing the Homebrew Endpoint service")
      config = File.join(home, ".config", "runewarp", "config.toml")
      identity = File.join(home, ".local", "share", "runewarp", "identity.key")
      [config, identity].each { |path| Core.die("#{path} already exists; run this only where no Runewarp setup exists") if File.exist?(path) }

      prefix = capture!("brew", "--prefix").strip
      log = File.join(prefix, "var", "log", "runewarp.log")
      started = false
      begin
        provision!(prefix: prefix, config: config, identity: identity)
        key_digest = Digest::SHA256.file(identity).hexdigest
        offset = File.exist?(log) ? File.size(log) : 0

        capture!("brew", "services", "start", formula)
        started = true
        wait_for(timeout, "the Endpoint did not log its fixture Service to #{log}") do
          running?(formula) && log_since(log, offset).include?(STARTED_MARKER)
        end
        check_log_paths!(formula, log)
        Core.note("started and logged to #{log}")

        capture!("brew", "services", "stop", formula)
        started = false
        wait_for(timeout, "the Homebrew service is still running after brew services stop") { !running?(formula) }
        Core.die("the Endpoint did not log #{STOPPED_MARKER.inspect} on stop") unless log_since(log, offset).include?(STOPPED_MARKER)
        Core.die("the service replaced #{identity}") unless Digest::SHA256.file(identity).hexdigest == key_digest
        Core.note("stopped after a graceful shutdown")
        Core.success("the Homebrew Endpoint service starts, logs to #{log} and stops")
      rescue Error
        print_log_tail(log, offset)
        raise
      ensure
        system("brew", "services", "stop", formula, out: File::NULL, err: File::NULL) if started
        [config, identity].each { |path| FileUtils.rm_f(path) }
      end
    end

    def timeout_seconds
      Integer(ENV.fetch("RUNEWARP_HOMEBREW_SERVICE_TIMEOUT", DEFAULT_TIMEOUT_SECONDS.to_s))
    end

    def provision!(prefix:, config:, identity:)
      env = XDG_VARIABLES.to_h { |name| [name, nil] }
      output = capture!(env, File.join(prefix, "bin", "runewarp"), "identity", "init")
      Core.die("runewarp identity init did not create #{identity}") unless File.file?(identity)
      Core.note(output.lines.first.to_s.strip)
      Core.note("Identity key: #{identity}")
      FileUtils.mkdir_p(File.dirname(config))
      File.write(config, FIXTURE_CONFIG)
      Core.note("Config: #{config}")
    end

    def service_info(formula)
      JSON.parse(capture!("brew", "services", "info", formula, "--json")).first || {}
    end

    def running?(formula)
      service_info(formula)["running"] == true
    end

    def check_log_paths!(formula, log)
      info = service_info(formula)
      %w[log_path error_log_path].each do |key|
        Core.die("the service #{key} is #{info[key].inspect}, expected #{log}") unless info[key] == log
      end
    end

    def log_since(log, offset)
      return "" unless File.exist?(log)

      File.open(log, "rb") do |file|
        file.seek([offset, file.size].min)
        file.read.to_s
      end
    end

    def wait_for(timeout, message)
      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
      until yield
        Core.die(message) if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline
        sleep(0.5)
      end
    end

    def print_log_tail(log, offset)
      tail = log_since(log, offset).lines.last(40)
      return if tail.empty?

      $stderr.puts("Service log since start (#{log}):")
      tail.each { |line| $stderr.puts("  #{line}") }
    end

    def capture!(*command)
      stdout, stderr, status = Open3.capture3(*command)
      label = command.reject { |part| part.is_a?(Hash) }.join(" ")
      Core.die("#{label} failed: #{stderr.strip}") unless status.success?
      stdout
    end
  end
end
