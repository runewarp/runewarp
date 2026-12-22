# frozen_string_literal: true

require_relative "support/test_helper"

class NpmLauncherTest < Minitest::Test
  def setup
    @dir = Dir.mktmpdir
    FileUtils.mkdir_p("#{@dir}/a path/native")
    FileUtils.cp("packaging/npm/runewarp", "#{@dir}/a path/runewarp")
    File.symlink("a path/runewarp", "#{@dir}/first link")
    File.symlink("#{@dir}/first link", "#{@dir}/cli")
    @env = { "PATH" => "#{@dir}:#{ENV.fetch('PATH')}" }
  end

  def teardown
    FileUtils.rm_rf(@dir)
  end

  def platform(os, arch)
    File.write("#{@dir}/uname", "#!/bin/sh\ncase $1 in -s) echo #{os};; -m) echo #{arch};; esac\n")
    File.chmod(0o755, "#{@dir}/uname")
  end

  def test_selects_native_executable_and_preserves_arguments_and_streams
    { %w[Darwin arm64] => "aarch64-apple-darwin",
      %w[Linux aarch64] => "aarch64-unknown-linux-musl",
      %w[Linux x86_64] => "x86_64-unknown-linux-musl" }.each do |platform, target|
      platform(*platform)
      path = "#{@dir}/a path/native/#{target}"
      File.write(path, %Q(#!/bin/sh\necho #{target} >&2\nprintf '<%s>' "$@"\ncat\nexit 37\n))
      File.chmod(0o755, path)
      out, err, status = Open3.capture3(@env, "cli", "two words", "*", "", "a'b", stdin_data: "input")
      assert_equal "<two words><*><><a'b>input", out
      assert_equal "#{target}\n", err
      assert_equal 37, status.exitstatus
    end
  end

  def test_unsupported_platform
    platform("Darwin", "x86_64")
    result = run_command("cli", env: @env)
    refute result.success?
    assert_includes result.stderr, "Darwin/x86_64"
    assert_includes result.stderr, "https://github.com/runewarp/runewarp/releases"
  end
end
