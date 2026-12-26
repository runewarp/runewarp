# frozen_string_literal: true

require_relative "../npm_package_test"
require "base64"
require "socket"

class NpmPackageTest
  def test_rebuild_from_signed_release_without_workflow_artifacts
    @version = "0.4.0"
    source = "#{@root}/source"
    Dir.mkdir(source)
    FileUtils.cp_r(%w[scripts packaging README.md CHANGELOG.md LICENSE-MIT LICENSE-APACHE], source)
    File.write("#{source}/Cargo.toml", File.read("Cargo.toml").sub(/^version = .*$/, 'version = "0.4.0"'))
    git = lambda do |*args|
      Runewarp::Shell.capture!("git", "-c", "core.hooksPath=/dev/null", "-c", "commit.gpgsign=false",
                               "-c", "user.name=test", "-c", "user.email=test@example.com", *args, chdir: source)
    end
    git.call("init", "-q")
    git.call("add", ".")
    git.call("commit", "-qm", "Release fixture")
    commit = git.call("rev-parse", "HEAD").strip
    @mtime = Archives.commit_time(source)
    FileUtils.rm_rf(@bundle)
    Dir.mkdir(@bundle)
    Archives.asset_names(@version).each { |name| File.write("#{@bundle}/#{name}", "unused") }
    # A stable version probe for the host, independent of the development checkout.
    File.write("#{@root}/probe.c", <<~C)
      #include <stdio.h>
      #include <string.h>
      int main(int argc, char **argv) {
        if (argc == 3) puts("Usage: runewarp run [OPTIONS]");
        else if (!strcmp(argv[1], "--version")) puts("runewarp 0.4.0");
        else if (!strcmp(argv[1], "--help")) puts("Usage: runewarp [OPTIONS]");
        else { fputs(argv[1], stderr); return 2; }
      }
    C
    Runewarp::Shell.capture!("cc", "#{@root}/probe.c", "-o", "#{@root}/probe")
    host = RUBY_PLATFORM.include?("darwin") ? TARGETS.first : TARGETS.fetch(RUBY_PLATFORM.start_with?("x86_64") ? 2 : 1)
    @binaries[host] = File.binread("#{@root}/probe")
    @binaries.each { |target, bytes| archive(target, bytes) }
    File.write("#{@bundle}/#{Archives.manifest_name(@version)}", Archives.manifest(@bundle, @version))
    env = { "PATH" => "#{@root}:#{ENV.fetch('PATH')}", "COMMIT" => commit, "BUNDLE" => @bundle }
    result = run_command("./scripts/release-archives", "pack-npm", "--dir", @bundle, "--out", @out, env: env, chdir: source)
    assert result.success?, result.stderr
    env["DIGEST"] = JSON.parse(result.stdout).fetch("sha256")
    FileUtils.rm_rf(@out)
    File.write("#{@bundle}/#{Archives.image_record_name(@version)}", "image")
    File.write("#{@root}/gh", <<~'GH')
      #!/usr/bin/env ruby
      require "digest"
      require "fileutils"
      require "json"
      case ARGV.shift(2)
      when ["api", "repos/runewarp/runewarp/git/ref/tags/v0.4.0"]
        puts JSON.generate(object: { type: "tag", sha: "tag" })
      when ["api", "repos/runewarp/runewarp/git/tags/tag"]
        puts JSON.generate(tag: "v0.4.0", verification: { signature: "fixture", verified: true },
                           object: { type: "commit", sha: ENV.fetch("COMMIT") })
      when ["release", "verify"]
        abort unless ARGV.first == "v0.4.0"
      when ["release", "download"]
        FileUtils.cp_r(Dir["#{ENV.fetch('BUNDLE')}/*"], ARGV.fetch(ARGV.index("--dir") + 1))
      when ["attestation", "verify"]
        path = ARGV.shift
        args = ARGV.each_slice(2).to_h
        abort unless args["--signer-workflow"] == "runewarp/runewarp/.github/workflows/release.yml"
        if path.end_with?(".tgz")
          abort "bad proof" unless args["--source-ref"] == ENV.fetch("REF", "refs/tags/v0.4.0") &&
            args["--source-digest"] == ENV.fetch("SOURCE", ENV.fetch("COMMIT")) &&
            Digest::SHA256.file(path).hexdigest == ENV.fetch("DIGEST")
        end
      else
        abort "unexpected gh command"
      end
    GH
    File.chmod(0o755, "#{@root}/gh")
    rebuild = lambda do |changes|
      run_command("./scripts/release-archives", "rebuild-npm", "--version", @version, "--out", @out,
                  env: env.merge(changes), chdir: source)
    end
    [{ "DIGEST" => "0" * 64 }, { "REF" => "refs/heads/main" }, { "SOURCE" => "a" * 40 }].each do |changes|
      result = rebuild.call(changes)
      refute result.success?
      assert_includes result.stderr, "bad proof"
      refute File.exist?(@out)
    end
    result = rebuild.call({})
    assert result.success?, result.stderr
    assert_equal env["DIGEST"], Digest::SHA256.file("#{@out}/runewarp-0.4.0.tgz").hexdigest

    # Workflow commit != release commit: run from the current workflow checkout (0.4.0-dev)
    # against the separate release source checkout (--repo-root).
    out_from_workflow = "#{@root}/out-from-workflow"
    result = run_command("./scripts/release-archives", "rebuild-npm", "--version", @version,
                         "--repo-root", source, "--out", out_from_workflow, env: env, chdir: REPO_ROOT)
    assert result.success?, result.stderr
    assert_equal env["DIGEST"], Digest::SHA256.file("#{out_from_workflow}/runewarp-0.4.0.tgz").hexdigest

    # Rejects pre-0.4 versions before invoking gh.
    result = run_command("./scripts/release-archives", "rebuild-npm", "--version", "0.3.0",
                         "--repo-root", source, "--out", "#{@root}/out-030", env: env, chdir: REPO_ROOT)
    refute result.success?
    assert_includes result.stderr, "0.4.0"
    refute File.exist?("#{@root}/out-030")

    # Rejects unexpected extra release asset and missing release asset.
    File.write("#{@bundle}/extra.bin", "sneaky")
    result = run_command("./scripts/release-archives", "rebuild-npm", "--version", @version,
                         "--repo-root", source, "--out", "#{@root}/out-extra", env: env, chdir: REPO_ROOT)
    refute result.success?
    assert_includes result.stderr, "unexpected or missing"
    File.unlink("#{@bundle}/extra.bin")

    missing = "#{@bundle}/#{Archives.archive_name(@version, TARGETS.first)}"
    saved = File.binread(missing)
    File.unlink(missing)
    result = run_command("./scripts/release-archives", "rebuild-npm", "--version", @version,
                         "--repo-root", source, "--out", "#{@root}/out-missing", env: env, chdir: REPO_ROOT)
    refute result.success?
    assert_includes result.stderr, "unexpected or missing"
    File.binwrite(missing, saved)

    # Full publish-npm-package --dry-run end-to-end with workflow_commit != release_commit
    # against a loopback fixture registry (no writes, no auth headers).
    integrity = "sha512-#{Digest::SHA512.file("#{out_from_workflow}/runewarp-0.4.0.tgz").base64digest}"
    workflow_commit = Runewarp::Shell.capture!("git", "-C", REPO_ROOT, "rev-parse", "HEAD").strip
    refute_equal(commit, workflow_commit)

    server = TCPServer.new("127.0.0.1", 0)
    port = server.addr[1]
    requests = []
    responses = [
      JSON.generate(
        "name" => "runewarp",
        "dist-tags" => { "latest" => "0.3.0" },
        "versions" => { "0.3.0" => { "name" => "runewarp", "version" => "0.3.0", "dist" => { "integrity" => "sha512-#{Base64.strict_encode64('0' * 64)}" } } }
      ),
      JSON.generate(
        "name" => "runewarp",
        "dist-tags" => { "latest" => "0.4.0" },
        "versions" => { "0.4.0" => { "name" => "runewarp", "version" => "0.4.0", "dist" => { "integrity" => "sha512-#{Base64.strict_encode64('1' * 64)}" } } }
      )
    ]
    thread = Thread.new do
      responses.each do |body|
        socket = server.accept
        req = +""
        while (line = socket.gets)
          req << line
          break if line == "\r\n"
        end
        requests << req
        socket.write("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: #{body.bytesize}\r\nConnection: close\r\n\r\n#{body}")
        socket.close
      end
    end

    summary_path = "#{@root}/step-summary.md"
    result = run_command(
      "./scripts/publish-npm-package",
      "--version", @version,
      "--repo-root", source,
      "--commit", commit,
      "--workflow-commit", workflow_commit,
      "--registry", "http://127.0.0.1:#{port}",
      "--dry-run",
      env: env.merge("GITHUB_STEP_SUMMARY" => summary_path),
      chdir: REPO_ROOT
    )
    assert result.success?, result.stderr
    parsed = JSON.parse(result.stdout)
    assert_equal(workflow_commit, parsed.fetch("workflow_commit"))
    assert_equal(commit, parsed.fetch("release_commit"))
    assert_equal(false, parsed.fetch("workflow_matches_release"))
    assert_equal(integrity, parsed.fetch("integrity"))
    assert_equal("absent", parsed.fetch("registry_state"))
    assert_equal("publish_latest", parsed.fetch("next_action"))
    summary = File.read(summary_path, encoding: "utf-8")
    assert_includes(summary, workflow_commit)
    assert_includes(summary, commit)
    assert_includes(summary, integrity)

    # Second call sees conflicting integrity and fails closed.
    result = run_command(
      "./scripts/publish-npm-package",
      "--version", @version,
      "--repo-root", source,
      "--commit", commit,
      "--workflow-commit", workflow_commit,
      "--registry", "http://127.0.0.1:#{port}",
      "--dry-run",
      env: env.merge("GITHUB_STEP_SUMMARY" => summary_path),
      chdir: REPO_ROOT
    )
    thread.join
    server.close
    refute result.success?
    assert_includes(result.stderr, "conflicting npm package")
    requests.each do |req|
      assert_match(%r{\AGET /runewarp HTTP/1\.1\r\n}, req)
      refute_match(/authorization:/i, req)
    end
  end
end
