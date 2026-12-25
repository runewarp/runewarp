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
  # runner and refuses to touch an existing config or identity. Every wait and every command
  # it runs gives up after the timeout.
  module HomebrewServiceSmoke
    module_function

    DEFAULT_TIMEOUT_SECONDS = 60
    # Resolves nowhere, so the Endpoint starts, logs its Service and keeps retrying.
    FIXTURE_CONFIG = <<~TOML
      relays = ["relay.invalid"]

      [[service]]
      name = "smoke"
      visitor-hostnames = ["*"]
      backend = "tcp://127.0.0.1:9"
    TOML
    STARTED_MARKER = "endpoint Service: Catch-all -> tcp://127.0.0.1:9 (passthrough)"
    STOPPED_MARKER = "graceful shutdown started"
    # Logged when `runewarp run` creates a key at a default path because none was there.
    CREATED_KEY_MARKER = "identity key created at"
    # launchd starts user agents with HOME but no XDG or Runewarp variables, so provision
    # without the ones that would move the identity or config away from the defaults.
    PROVISION_UNSET = %w[XDG_CONFIG_HOME XDG_DATA_HOME XDG_STATE_HOME RUNEWARP_CONFIG RUNEWARP_IDENTITY_KEY].freeze

    def run!(formula:, home: Dir.home, timeout: timeout_seconds)
      Core.section("Live-testing the Homebrew Endpoint service")
      config = File.join(home, ".config", "runewarp", "config.toml")
      identity = File.join(home, ".local", "share", "runewarp", "identity.key")
      # lstat-based, so a dangling symlink counts as existing too.
      [config, identity].each { |path| Core.die("#{path} already exists; run this only where no Runewarp setup exists") if File.exist?(path) || File.symlink?(path) }

      prefix = capture!("brew", "--prefix", timeout: timeout).strip
      log = File.join(prefix, "var", "log", "runewarp.log")
      offset = File.exist?(log) ? File.size(log) : 0
      started = false
      created = []
      begin
        provision!(prefix: prefix, config: config, identity: identity, created: created, timeout: timeout)
        key_digest = Digest::SHA256.file(identity).hexdigest

        capture!("brew", "services", "start", formula, timeout: timeout)
        started = true
        wait_for(timeout, "the Endpoint did not log its fixture Service to #{log}") do
          running?(formula, timeout) && log_since(log, offset).include?(STARTED_MARKER)
        end
        Core.die("the Endpoint created its own identity key instead of using #{identity}") if log_since(log, offset).include?(CREATED_KEY_MARKER)
        check_log_paths!(formula, log, timeout)
        Core.note("started and logged to #{log}")

        # `brew services stop` can warn and still succeed, and a KeepAlive job can sit
        # loaded between launches with no PID, so wait until launchd has dropped it. The stop
        # itself waits for the drain, so it gets twice the timeout.
        capture!("brew", "services", "stop", formula, timeout: timeout * 2)
        wait_for(timeout, "the Homebrew service is still running after brew services stop") { gone?(formula, timeout) }
        started = false
        Core.die("the Endpoint did not log #{STOPPED_MARKER.inspect} on stop") unless log_since(log, offset).include?(STOPPED_MARKER)
        Core.die("the service replaced #{identity}") unless Digest::SHA256.file(identity).hexdigest == key_digest
        Core.note("stopped after a graceful shutdown")
        Core.success("the Homebrew Endpoint service starts, logs to #{log} and stops")
      rescue Error
        print_log_tail(log, offset)
        raise
      ensure
        begin
          run("brew", "services", "stop", formula, timeout: timeout * 2) if started
        rescue Error => e
          Core.warn("cleanup: #{e.message}")
        end
        created.each { |path| FileUtils.rm_f(path) }
      end
    end

    def timeout_seconds
      Integer(ENV.fetch("RUNEWARP_HOMEBREW_SERVICE_TIMEOUT", DEFAULT_TIMEOUT_SECONDS.to_s))
    end

    # Records each file it creates in `created`, so cleanup removes only those.
    def provision!(prefix:, config:, identity:, created:, timeout:)
      env = PROVISION_UNSET.to_h { |name| [name, nil] }
      output = capture!(env, File.join(prefix, "bin", "runewarp"), "identity", "init", timeout: timeout)
      Core.die("runewarp identity init did not create #{identity}") unless File.file?(identity)
      created << identity
      Core.note(output.lines.first.to_s.strip)
      Core.note("Identity key: #{identity}")
      FileUtils.mkdir_p(File.dirname(config))
      File.open(config, File::WRONLY | File::CREAT | File::EXCL) { |file| file.write(FIXTURE_CONFIG) }
      created << config
      Core.note("Config: #{config}")
    end

    def service_info(formula, timeout)
      JSON.parse(capture!("brew", "services", "info", formula, "--json", timeout: timeout)).first || {}
    end

    def running?(formula, timeout)
      service_info(formula, timeout)["running"] == true
    end

    def gone?(formula, timeout)
      info = service_info(formula, timeout)
      %w[running loaded registered].none? { |key| info[key] == true }
    end

    def check_log_paths!(formula, log, timeout)
      info = service_info(formula, timeout)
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

    def capture!(*command, timeout:)
      stdout, stderr, status = run(*command, timeout: timeout)
      Core.die("#{label(command)} failed: #{stderr.strip}") unless status.success?
      stdout
    end

    # Runs a command in its own process group and kills the group if it outlives the timeout,
    # since `brew` is a shell wrapper around Ruby. Returns stdout, stderr and the status.
    def run(*command, timeout:)
      Open3.popen3(*command, pgroup: true) do |stdin, stdout, stderr, wait|
        stdin.close
        out = Thread.new { stdout.read }
        err = Thread.new { stderr.read }
        unless wait.join(timeout)
          [:TERM, :KILL].each do |signal|
            Process.kill(signal, -wait.pid)
            break if wait.join(5)
          rescue Errno::ESRCH
            break
          end
          Core.die("#{label(command)} timed out after #{timeout}s")
        end
        [out.value, err.value, wait.value]
      end
    end

    def label(command)
      command.reject { |part| part.is_a?(Hash) }.join(" ")
    end
  end
end
