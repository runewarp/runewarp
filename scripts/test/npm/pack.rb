# frozen_string_literal: true

require_relative "../npm_package_test"

class NpmPackageTest
  def test_real_pack
    host = RUBY_PLATFORM.include?("darwin") ? TARGETS.first : TARGETS.fetch(RUBY_PLATFORM.start_with?("x86_64") ? 2 : 1)
    @binaries[host] = File.binread("target/debug/runewarp")
    archive(host, @binaries.fetch(host))
    result = pack
    assert result.success?, result.stderr
    assert_includes result.stderr, "Offline npm smoke passed"
    warn result.stdout
    path = "#{@out}/runewarp-#{@version}.tgz"
    assert File.file?(path)
    assert_includes result.stdout, Digest::SHA256.file(path).hexdigest
    commit = Runewarp::Shell.capture!("git", "rev-parse", "HEAD").strip
    smoke = run_command("./scripts/release-archives", "smoke-npm", "--dir", @out, "--version", @version,
                        "--commit", commit, "--sha256", JSON.parse(result.stdout).fetch("sha256"))
    assert smoke.success?, smoke.stderr
    assert_includes smoke.stderr, "Offline npm smoke passed"
    entries = Archives.read_tar(Zlib::GzipReader.open(path, &:read).b, path)
    assert_equal 8, entries.size
    files = entries.to_h { |entry| [entry[:name], entry[:data]] }
    @binaries.each { |target, bytes| assert_equal bytes, files.fetch("package/native/#{target}") }
    @contract.license_files.each { |name, bytes| assert_equal bytes, files.fetch("package/#{name}") }
    metadata = JSON.parse(files.fetch("package/package.json"))
    assert_equal "runewarp", metadata.fetch("name")
    assert_equal @version, metadata.fetch("version")
    assert_equal "MIT OR Apache-2.0", metadata.fetch("license")
    assert_equal({ "runewarp" => "runewarp" }, metadata.fetch("bin"))
    assert_empty metadata.keys & %w[scripts dependencies optionalDependencies peerDependencies]
    assert_includes files.fetch("package/README.md"), "runewarp run"
    check_signals(path, host)
  end

  # Use a signal witness in a disposable install after testing the unchanged native bytes.
  def check_signals(path, host)
    env = { "HOME" => @root, "npm_config_cache" => "#{@root}/cache", "npm_config_ignore_scripts" => "true" }
    File.write("#{@root}/package.json", "{}")
    result = run_command("npm", "install", "--offline", "--ignore-scripts", "--no-audit", path, env: env, chdir: @root)
    assert result.success?, result.stderr
    File.write("#{@root}/node_modules/runewarp/native/#{host}", <<~PROBE)
      #!#{RbConfig.ruby}
      $stdout.sync = true
      trap("HUP") { puts "reload" }
      trap("TERM") { puts "stop"; exit }
      puts Process.pid
      sleep
    PROBE

    [["./node_modules/.bin/runewarp"], %w[npx --offline --yes=false -- runewarp]].each do |command|
      reader, writer = IO.pipe
      pid = Process.spawn(env, *command, chdir: @root, out: writer, pgroup: true)
      writer.close
      begin
        assert IO.select([reader], nil, nil, 10)
        native = Integer(reader.gets)
        command.first == "npx" ? refute_equal(pid, native) : assert_equal(pid, native)
        # npx can exit on HUP. Address the whole process group as a terminal would.
        target = command.first == "npx" ? -pid : pid
        { "HUP" => "reload", "TERM" => "stop" }.each do |signal, expected|
          Process.kill(signal, target)
          assert IO.select([reader], nil, nil, 10)
          assert_equal "#{expected}\n", reader.gets
        end
      ensure
        reader.close
        Process.kill("KILL", -pid) rescue nil
        Process.wait(pid)
      end
    end
  end
end
