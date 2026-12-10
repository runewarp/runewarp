# frozen_string_literal: true

require_relative "support/test_helper"
require_relative "../lib/runewarp"

class HomebrewTest < Minitest::Test
  MACOS_ARM_SHA = "1" * 64
  LINUX_ARM_SHA = "2" * 64
  LINUX_X64_SHA = "3" * 64

  EXPECTED_STABLE_FORMULA = <<~'RUBY'
    class Runewarp < Formula
      desc "Ingress tunneling platform for exposing local services over outbound QUIC"
      homepage "https://runewarp.com"
      license "Apache-2.0"

      head do
        url "https://github.com/runewarp/runewarp.git", branch: "main"
        depends_on "rust" => :build
      end

      on_macos do
        on_arm do
          url "https://github.com/runewarp/runewarp/releases/download/v0.3.0/runewarp-0.3.0-aarch64-apple-darwin.tar.gz"
          sha256 "1111111111111111111111111111111111111111111111111111111111111111"
        end
      end

      on_linux do
        on_arm do
          url "https://github.com/runewarp/runewarp/releases/download/v0.3.0/runewarp-0.3.0-aarch64-unknown-linux-gnu.tar.gz"
          sha256 "2222222222222222222222222222222222222222222222222222222222222222"
        end

        on_intel do
          url "https://github.com/runewarp/runewarp/releases/download/v0.3.0/runewarp-0.3.0-x86_64-unknown-linux-gnu.tar.gz"
          sha256 "3333333333333333333333333333333333333333333333333333333333333333"
        end
      end

      def install
        if build.head?
          system "cargo", "install", *std_cargo_args
        else
          bin.install "runewarp"
        end
      end

      test do
        assert_match(/\Arunewarp \d+\.\d+\.\d+/, shell_output("#{bin}/runewarp --version"))
      end
    end
  RUBY

  # The macOS Endpoint service, rendered for releases whose CLI has `runewarp run`.
  SERVICE_BLOCK = <<~'RUBY'
    service do
      run macos: [opt_bin/"runewarp", "run"]
      keep_alive true
      stop_timeout 90
      log_path var/"log/runewarp.log"
      error_log_path var/"log/runewarp.log"
    end
  RUBY

  def write_manifest(dir, version:, macos_arm: MACOS_ARM_SHA, linux_arm: LINUX_ARM_SHA, linux_x64: LINUX_X64_SHA)
    path = File.join(dir, "runewarp-#{version}-sha256sums.txt")
    lines = []
    lines << "#{macos_arm}  runewarp-#{version}-aarch64-apple-darwin.tar.gz" if macos_arm
    lines << "#{linux_arm}  runewarp-#{version}-aarch64-unknown-linux-gnu.tar.gz" if linux_arm
    lines << "#{linux_x64}  runewarp-#{version}-x86_64-unknown-linux-gnu.tar.gz" if linux_x64
    lines << "#{'4' * 64}  runewarp_#{version}_amd64.deb"
    File.write(path, "#{lines.sort.join("\n")}\n", encoding: "utf-8")
    path
  end

  def test_render_stable_formula_matches_golden_output
    Dir.mktmpdir("homebrew-render") do |dir|
      manifest = write_manifest(dir, version: "0.3.0")

      rendered = Runewarp::Homebrew.render(
        version: "0.3.0",
        manifest_path: manifest,
        url_base: "https://github.com/runewarp/runewarp/releases/download/v0.3.0/",
        repo_root: REPO_ROOT
      )

      assert_equal(EXPECTED_STABLE_FORMULA, rendered)
    end
  end

  def test_render_formula_runs_the_endpoint_as_a_macos_service_from_0_4_0
    Dir.mktmpdir("homebrew-render-service") do |dir|
      %w[0.4.0 0.4.0-dev 1.2.3].each do |version|
        rendered = Runewarp::Homebrew.render(
          version: version,
          manifest_path: write_manifest(dir, version: version),
          url_base: "https://github.com/runewarp/runewarp/releases/download/v#{version}",
          repo_root: REPO_ROOT
        )

        expected = EXPECTED_STABLE_FORMULA.gsub("0.3.0", version)
          .sub("\n  test do", "\n#{SERVICE_BLOCK.gsub(/^/, '  ')}\n  test do")
        expected = expected.sub("  license", "  version #{version.inspect}\n  license") if version.include?("-")
        assert_equal(expected, rendered, version)
      end
    end
  end

  # The formula serves its own three archives whatever else a release ships, so a manifest
  # with the musl and armv7 archives renders the same formula as the three-archive HEAD fixture.
  def test_render_uses_only_the_three_homebrew_archives_of_a_0_4_release
    Dir.mktmpdir("homebrew-render-musl") do |dir|
      head_fixture = write_manifest(dir, version: "0.4.0")
      expected = Runewarp::Homebrew.render(version: "0.4.0", manifest_path: head_fixture, url_base: "https://example.test/v0.4.0", repo_root: REPO_ROOT)

      full = File.join(dir, "full-sha256sums.txt")
      extra_lines = %w[aarch64-unknown-linux-musl x86_64-unknown-linux-musl armv7-unknown-linux-gnueabihf].map { |target| "#{'5' * 64}  runewarp-0.4.0-#{target}.tar.gz\n" }
      File.write(full, File.read(head_fixture) + extra_lines.join)
      rendered = Runewarp::Homebrew.render(version: "0.4.0", manifest_path: full, url_base: "https://example.test/v0.4.0", repo_root: REPO_ROOT)

      assert_equal(expected, rendered)
      refute_includes(rendered, "musl")
      refute_includes(rendered, "armv7")
      assert_equal(3, rendered.scan(/^\s+url "https:\/\/example\.test/).length)
    end
  end

  def test_render_formula_has_no_service_for_releases_before_runewarp_run
    Dir.mktmpdir("homebrew-render-no-service") do |dir|
      %w[0.3.0 0.3.9].each do |version|
        rendered = Runewarp::Homebrew.render(
          version: version,
          manifest_path: write_manifest(dir, version: version),
          url_base: "https://github.com/runewarp/runewarp/releases/download/v#{version}",
          repo_root: REPO_ROOT
        )

        refute_includes(rendered, "service do", version)
      end
    end
  end

  def test_render_dev_formula_includes_explicit_version_and_file_url_base
    Dir.mktmpdir("homebrew-render-dev") do |dir|
      manifest = write_manifest(dir, version: "0.4.0-dev")

      rendered = Runewarp::Homebrew.render(
        version: "0.4.0-dev",
        manifest_path: manifest,
        url_base: "file:///tmp/dist/",
        repo_root: REPO_ROOT
      )

      assert_includes(rendered, '  version "0.4.0-dev"')
      assert_includes(rendered, 'url "file:///tmp/dist/runewarp-0.4.0-dev-aarch64-apple-darwin.tar.gz"')
      assert_includes(rendered, 'url "file:///tmp/dist/runewarp-0.4.0-dev-aarch64-unknown-linux-gnu.tar.gz"')
      assert_includes(rendered, 'url "file:///tmp/dist/runewarp-0.4.0-dev-x86_64-unknown-linux-gnu.tar.gz"')
    end
  end

  def test_render_rejects_missing_target_or_invalid_sha256_in_manifest
    Dir.mktmpdir("homebrew-render-invalid") do |dir|
      missing = write_manifest(dir, version: "0.3.0", linux_arm: nil)
      error = assert_raises(Runewarp::Error) do
        Runewarp::Homebrew.render(
          version: "0.3.0",
          manifest_path: missing,
          url_base: "https://example.invalid/v0.3.0",
          repo_root: REPO_ROOT
        )
      end
      assert_includes(error.message, "aarch64-unknown-linux-gnu")

      bad_sha = write_manifest(dir, version: "0.3.0", macos_arm: "not-a-sha")
      error = assert_raises(Runewarp::Error) do
        Runewarp::Homebrew.render(
          version: "0.3.0",
          manifest_path: bad_sha,
          url_base: "https://example.invalid/v0.3.0",
          repo_root: REPO_ROOT
        )
      end
      assert_includes(error.message, "invalid")
    end
  end

  def test_render_entrypoint_writes_formula_to_stdout_and_file
    Dir.mktmpdir("homebrew-render-cli") do |dir|
      manifest = write_manifest(dir, version: "0.3.0")
      out_path = File.join(dir, "Formula", "runewarp.rb")

      stdout_result = run_command(
        ruby_script("scripts", "render-homebrew-formula"),
        "--version", "0.3.0",
        "--manifest", manifest,
        "--url-base", "https://github.com/runewarp/runewarp/releases/download/v0.3.0"
      )
      assert(stdout_result.success?, stdout_result.stderr)
      assert_equal(EXPECTED_STABLE_FORMULA, stdout_result.stdout)

      file_result = run_command(
        ruby_script("scripts", "render-homebrew-formula"),
        "--version", "0.3.0",
        "--manifest", manifest,
        "--url-base", "https://github.com/runewarp/runewarp/releases/download/v0.3.0",
        "--out", out_path
      )
      assert(file_result.success?, file_result.stderr)
      assert_equal(EXPECTED_STABLE_FORMULA, File.read(out_path, encoding: "utf-8"))
      assert_includes(file_result.stderr, "==> Rendering Homebrew formula")
    end
  end

  def create_bare_tap_and_clone(dir)
    bare = File.join(dir, "homebrew-tap.git")
    clone = File.join(dir, "homebrew-tap")
    system("git", "init", "--bare", "-q", "-b", "main", bare, exception: true)
    system("git", "clone", "-q", bare, clone, exception: true)
    [bare, clone]
  end

  def git_out(repo, *args)
    result = run_command("git", "-C", repo, *args)
    assert(result.success?, "git #{args.join(' ')} failed: #{result.stderr}")
    result.stdout.strip
  end

  def test_publish_bootstraps_empty_tap_and_pushes_main
    Dir.mktmpdir("homebrew-bootstrap") do |dir|
      bare, clone = create_bare_tap_and_clone(dir)
      manifest = write_manifest(dir, version: "0.3.0")

      result = Runewarp::Homebrew.publish!(
        tap_dir: clone,
        version: "0.3.0",
        manifest_path: manifest,
        url_base: "https://github.com/runewarp/runewarp/releases/download/v0.3.0",
        repo_root: REPO_ROOT,
        dry_run: false
      )

      assert_equal(:bootstrapped, result[:status])
      assert_equal("main", git_out(clone, "rev-parse", "--abbrev-ref", "HEAD"))
      assert_equal("Runewarp Maintainers <maintainers@runewarp.com>", git_out(clone, "log", "-1", "--format=%an <%ae>"))
      assert_equal(EXPECTED_STABLE_FORMULA, File.read(File.join(clone, "Formula", "runewarp.rb"), encoding: "utf-8"))
      assert(File.file?(File.join(clone, "README.md")))
      assert_equal(git_out(clone, "rev-parse", "HEAD"), git_out(bare, "rev-parse", "refs/heads/main"))
    end
  end

  def test_publish_dry_run_does_not_mutate_commit_or_push
    Dir.mktmpdir("homebrew-dry-run") do |dir|
      bare, clone = create_bare_tap_and_clone(dir)
      manifest = write_manifest(dir, version: "0.3.0")

      result = Runewarp::Homebrew.publish!(
        tap_dir: clone,
        version: "0.3.0",
        manifest_path: manifest,
        url_base: "https://github.com/runewarp/runewarp/releases/download/v0.3.0",
        repo_root: REPO_ROOT,
        dry_run: true
      )

      assert_equal(:dry_run, result[:status])
      refute(File.exist?(File.join(clone, "Formula", "runewarp.rb")))
      refute(File.exist?(File.join(clone, "README.md")))
      refute(run_command("git", "-C", bare, "rev-parse", "--verify", "refs/heads/main").success?)
    end
  end

  def test_publish_skips_commit_when_formula_is_unchanged
    Dir.mktmpdir("homebrew-unchanged") do |dir|
      bare, clone = create_bare_tap_and_clone(dir)
      manifest = write_manifest(dir, version: "0.3.0")

      Runewarp::Homebrew.publish!(
        tap_dir: clone,
        version: "0.3.0",
        manifest_path: manifest,
        url_base: "https://github.com/runewarp/runewarp/releases/download/v0.3.0",
        repo_root: REPO_ROOT,
        dry_run: false
      )
      first_sha = git_out(bare, "rev-parse", "refs/heads/main")

      second = Runewarp::Homebrew.publish!(
        tap_dir: clone,
        version: "0.3.0",
        manifest_path: manifest,
        url_base: "https://github.com/runewarp/runewarp/releases/download/v0.3.0",
        repo_root: REPO_ROOT,
        dry_run: false
      )

      assert_equal(:unchanged, second[:status])
      assert_equal(first_sha, git_out(bare, "rev-parse", "refs/heads/main"))
      assert_equal("1", git_out(clone, "rev-list", "--count", "HEAD"))
    end
  end

  def test_publish_updates_to_higher_version_and_refuses_lower_version
    Dir.mktmpdir("homebrew-version-order") do |dir|
      bare, clone = create_bare_tap_and_clone(dir)
      manifest_030 = write_manifest(dir, version: "0.3.0")
      manifest_040 = write_manifest(dir, version: "0.4.0", macos_arm: "a" * 64, linux_arm: "b" * 64, linux_x64: "c" * 64)
      manifest_029 = write_manifest(dir, version: "0.2.9")

      Runewarp::Homebrew.publish!(
        tap_dir: clone,
        version: "0.3.0",
        manifest_path: manifest_030,
        url_base: "https://github.com/runewarp/runewarp/releases/download/v0.3.0",
        repo_root: REPO_ROOT,
        dry_run: false
      )

      updated = Runewarp::Homebrew.publish!(
        tap_dir: clone,
        version: "0.4.0",
        manifest_path: manifest_040,
        url_base: "https://github.com/runewarp/runewarp/releases/download/v0.4.0",
        repo_root: REPO_ROOT,
        dry_run: false
      )
      assert_equal(:updated, updated[:status])
      sha_040 = git_out(bare, "rev-parse", "refs/heads/main")
      assert_equal("2", git_out(clone, "rev-list", "--count", "HEAD"))

      [false, true].each do |dry_run|
        error = assert_raises(Runewarp::Error) do
          Runewarp::Homebrew.publish!(
            tap_dir: clone,
            version: "0.2.9",
            manifest_path: manifest_029,
            url_base: "https://github.com/runewarp/runewarp/releases/download/v0.2.9",
            repo_root: REPO_ROOT,
            dry_run: dry_run
          )
        end
        assert_includes(error.message, "0.2.9")
        assert_includes(error.message, "0.4.0")
      end

      assert_equal(sha_040, git_out(bare, "rev-parse", "refs/heads/main"))
      assert_includes(File.read(File.join(clone, "Formula", "runewarp.rb"), encoding: "utf-8"), "runewarp-0.4.0-")
    end
  end

  def test_publish_entrypoint_supports_dry_run_and_real_publish
    Dir.mktmpdir("homebrew-publish-cli") do |dir|
      bare, clone = create_bare_tap_and_clone(dir)
      manifest = write_manifest(dir, version: "0.3.0")

      dry = run_command(
        ruby_script("scripts", "publish-homebrew-tap"),
        "--tap-dir", clone,
        "--version", "0.3.0",
        "--manifest", manifest,
        "--url-base", "https://github.com/runewarp/runewarp/releases/download/v0.3.0",
        "--dry-run"
      )
      assert(dry.success?, dry.stderr)
      assert_includes(dry.stderr, "==> Publishing Homebrew formula")
      assert_includes(dry.stderr, "Dry run")
      refute(File.exist?(File.join(clone, "Formula", "runewarp.rb")))

      real = run_command(
        ruby_script("scripts", "publish-homebrew-tap"),
        "--tap-dir", clone,
        "--version", "0.3.0",
        "--manifest", manifest,
        "--url-base", "https://github.com/runewarp/runewarp/releases/download/v0.3.0"
      )
      assert(real.success?, real.stderr)
      assert_includes(real.stderr, "done:")
      assert_equal(git_out(clone, "rev-parse", "HEAD"), git_out(bare, "rev-parse", "refs/heads/main"))
    end
  end

  def evaluate_formula(rendered, mac:, arm:, head:)
    eval_ns = Module.new
    os_mod = Module.new
    os_mod.define_singleton_method(:mac?) { mac }
    os_mod.define_singleton_method(:linux?) { !mac }
    cpu_mod = Module.new
    cpu_mod.define_singleton_method(:arm?) { arm }
    cpu_mod.define_singleton_method(:intel?) { !arm }
    hw_mod = Module.new
    hw_mod.const_set(:CPU, cpu_mod)

    shared_meta = { mac: mac, arm: arm, head_deps: [], stable_deps: [] }
    dsl_base = Class.new do
      define_singleton_method(:meta) { shared_meta }

      class << self
        def desc(val) = (meta[:desc] = val)
        def homepage(val) = (meta[:homepage] = val)
        def version(val) = (meta[:version] = val)
        def license(val) = (meta[:license] = val)
        def url(val, **opts)
          if meta[:in_head]
            meta[:head_url] = val
            meta[:head_opts] = opts
          else
            meta[:stable_url] = val
          end
        end
        def sha256(val) = (meta[:stable_sha256] = val)
        def depends_on(val) = (meta[:in_head] ? (meta[:head_deps] << val) : (meta[:stable_deps] << val))
        def head(&block)
          meta[:in_head] = true
          instance_eval(&block)
        ensure
          meta[:in_head] = false
        end
        def on_macos(&block) = (instance_eval(&block) if meta[:mac])
        def on_linux(&block) = (instance_eval(&block) unless meta[:mac])
        def on_arm(&block) = (instance_eval(&block) if meta[:arm])
        def on_intel(&block) = (instance_eval(&block) unless meta[:arm])
        def service(&block) = (meta[:service_block] = block)
        def test(&block) = (meta[:test_block] = block)
      end

      attr_reader :calls, :odie_message

      def initialize(head:)
        @head = head
        @calls = []
        @odie_message = nil
      end

      def build
        head_flag = @head
        Object.new.tap { |obj| obj.define_singleton_method(:head?) { head_flag } }
      end

      def std_cargo_args = ["--locked", "--root", "/prefix", "--path", "."]
      def system(*args) = (@calls << [:system, args])
      def odie(msg) = raise("ODIE: #{msg}")
      def bin
        calls_ref = @calls
        Object.new.tap { |obj| obj.define_singleton_method(:install) { |name| calls_ref << [:bin_install, name] } }
      end
    end

    eval_ns.const_set(:Formula, dsl_base)
    eval_ns.const_set(:OS, os_mod)
    eval_ns.const_set(:Hardware, hw_mod)
    eval_ns.module_eval(rendered, "Formula/runewarp.rb", 1)

    formula_class = eval_ns.const_get(:Runewarp)
    [formula_class.meta, formula_class.new(head: head)]
  end

  def test_intel_macos_stable_is_unsupported_while_head_builds_from_source
    Dir.mktmpdir("homebrew-intel-macos") do |dir|
      manifest = write_manifest(dir, version: "0.3.0")
      rendered = Runewarp::Homebrew.render(
        version: "0.3.0",
        manifest_path: manifest,
        url_base: "https://github.com/runewarp/runewarp/releases/download/v0.3.0",
        repo_root: REPO_ROOT
      )

      stable_meta, _stable_instance = evaluate_formula(rendered, mac: true, arm: false, head: false)
      assert_nil(stable_meta[:stable_url], "Intel macOS must not define a stable tarball URL so Homebrew reports it as HEAD-only")
      assert_empty(stable_meta[:stable_deps], "rust build dep must be scoped to head only")

      head_meta, head_instance = evaluate_formula(rendered, mac: true, arm: false, head: true)
      assert_equal("https://github.com/runewarp/runewarp.git", head_meta[:head_url])
      assert_equal({ branch: "main" }, head_meta[:head_opts])
      assert_equal([{ "rust" => :build }], head_meta[:head_deps])
      head_instance.install
      assert_equal([[:system, ["cargo", "install", "--locked", "--root", "/prefix", "--path", "."]]], head_instance.calls)
      assert_equal(1, head_instance.calls.first[1].count("--locked"), "must not pass duplicate --locked alongside std_cargo_args")

      arm_meta, arm_instance = evaluate_formula(rendered, mac: true, arm: true, head: false)
      assert_includes(arm_meta[:stable_url], "runewarp-0.3.0-aarch64-apple-darwin.tar.gz")
      assert_equal(MACOS_ARM_SHA, arm_meta[:stable_sha256])
      arm_instance.install
      assert_equal([[:bin_install, "runewarp"]], arm_instance.calls)
    end
  end

  def test_publish_rejects_dirty_tap_checkout_with_unrelated_staged_file
    Dir.mktmpdir("homebrew-dirty") do |dir|
      bare, clone = create_bare_tap_and_clone(dir)
      manifest = write_manifest(dir, version: "0.3.0")

      File.write(File.join(clone, "unrelated.txt"), "secret\n", encoding: "utf-8")
      system("git", "-C", clone, "add", "unrelated.txt", exception: true)

      result = run_command(
        ruby_script("scripts", "publish-homebrew-tap"),
        "--tap-dir", clone,
        "--version", "0.3.0",
        "--manifest", manifest,
        "--url-base", "https://github.com/runewarp/runewarp/releases/download/v0.3.0"
      )

      refute(result.success?)
      assert_includes(result.stderr, "uncommitted or staged changes")
      refute(run_command("git", "-C", bare, "rev-parse", "--verify", "refs/heads/main").success?)
    end
  end

  def test_publish_retry_pushes_local_commit_after_rejected_push
    Dir.mktmpdir("homebrew-retry-push") do |dir|
      bare, clone = create_bare_tap_and_clone(dir)
      manifest = write_manifest(dir, version: "0.3.0")
      flag_file = File.join(dir, "fail-once")
      File.write(flag_file, "1", encoding: "utf-8")

      hook_path = File.join(bare, "hooks", "pre-receive")
      File.write(hook_path, <<~SH, encoding: "utf-8")
        #!/bin/sh
        if [ -f "#{flag_file}" ]; then
          rm -f "#{flag_file}"
          echo "simulated transient push rejection" >&2
          exit 1
        fi
        exit 0
      SH
      File.chmod(0o755, hook_path)

      first = run_command(
        ruby_script("scripts", "publish-homebrew-tap"),
        "--tap-dir", clone,
        "--version", "0.3.0",
        "--manifest", manifest,
        "--url-base", "https://github.com/runewarp/runewarp/releases/download/v0.3.0"
      )
      refute(first.success?)
      refute(run_command("git", "-C", bare, "rev-parse", "--verify", "refs/heads/main").success?)
      pending_sha = git_out(clone, "rev-parse", "HEAD")

      second = run_command(
        ruby_script("scripts", "publish-homebrew-tap"),
        "--tap-dir", clone,
        "--version", "0.3.0",
        "--manifest", manifest,
        "--url-base", "https://github.com/runewarp/runewarp/releases/download/v0.3.0"
      )
      assert(second.success?, second.stderr)
      assert_equal(pending_sha, git_out(bare, "rev-parse", "refs/heads/main"))
      assert_equal("1", git_out(clone, "rev-list", "--count", "HEAD"))
    end
  end

  def test_publish_refuses_to_push_unrelated_local_commit_when_formula_is_unchanged
    Dir.mktmpdir("homebrew-unrelated-commit") do |dir|
      bare, clone = create_bare_tap_and_clone(dir)
      manifest = write_manifest(dir, version: "0.3.0")

      Runewarp::Homebrew.publish!(
        tap_dir: clone,
        version: "0.3.0",
        manifest_path: manifest,
        url_base: "https://github.com/runewarp/runewarp/releases/download/v0.3.0",
        repo_root: REPO_ROOT,
        dry_run: false
      )
      remote_sha = git_out(bare, "rev-parse", "refs/heads/main")

      File.write(File.join(clone, "README.md"), "# Local unpushed edit\n", encoding: "utf-8")
      system("git", "-C", clone, "-c", "user.name=Runewarp Maintainers", "-c", "user.email=maintainers@runewarp.com", "add", "README.md", exception: true)
      system("git", "-C", clone, "-c", "user.name=Runewarp Maintainers", "-c", "user.email=maintainers@runewarp.com", "commit", "-q", "-m", "Unrelated README edit", exception: true)

      result = run_command(
        ruby_script("scripts", "publish-homebrew-tap"),
        "--tap-dir", clone,
        "--version", "0.3.0",
        "--manifest", manifest,
        "--url-base", "https://github.com/runewarp/runewarp/releases/download/v0.3.0"
      )
      refute(result.success?)
      assert_includes(result.stderr, "unexpected files")
      assert_equal(remote_sha, git_out(bare, "rev-parse", "refs/heads/main"))
    end
  end

  def test_publish_fails_closed_on_unrecognized_existing_formula_version_and_handles_single_quotes
    Dir.mktmpdir("homebrew-unrecognized-version") do |dir|
      _bare, clone = create_bare_tap_and_clone(dir)
      manifest = write_manifest(dir, version: "0.3.0")

      FileUtils.mkdir_p(File.join(clone, "Formula"))
      File.write(File.join(clone, "Formula", "runewarp.rb"), "class Runewarp < Formula\n  url 'https://example.invalid/custom.tar.gz'\nend\n", encoding: "utf-8")
      system("git", "-C", clone, "checkout", "-B", "main", exception: true)
      system("git", "-C", clone, "-c", "user.name=Test", "-c", "user.email=test@example.com", "add", "Formula/runewarp.rb", exception: true)
      system("git", "-C", clone, "-c", "user.name=Test", "-c", "user.email=test@example.com", "commit", "-q", "-m", "init", exception: true)

      err = assert_raises(Runewarp::Error) do
        Runewarp::Homebrew.publish!(
          tap_dir: clone,
          version: "0.3.0",
          manifest_path: manifest,
          url_base: "https://github.com/runewarp/runewarp/releases/download/v0.3.0",
          repo_root: REPO_ROOT,
          dry_run: true
        )
      end
      assert_includes(err.message, "could not determine existing version")

      File.write(File.join(clone, "Formula", "runewarp.rb"), "class Runewarp < Formula\n  version '0.5.0'\nend\n", encoding: "utf-8")
      system("git", "-C", clone, "-c", "user.name=Test", "-c", "user.email=test@example.com", "add", "Formula/runewarp.rb", exception: true)
      system("git", "-C", clone, "-c", "user.name=Test", "-c", "user.email=test@example.com", "commit", "-q", "-m", "single-quoted", exception: true)

      downgrade = assert_raises(Runewarp::Error) do
        Runewarp::Homebrew.publish!(
          tap_dir: clone,
          version: "0.3.0",
          manifest_path: manifest,
          url_base: "https://github.com/runewarp/runewarp/releases/download/v0.3.0",
          repo_root: REPO_ROOT,
          dry_run: true
        )
      end
      assert_includes(downgrade.message, "0.5.0")

      nested_formula = <<~RUBY
        class Runewarp < Formula
          resource "helper" do
            version '0.1.0'
          end
          url "https://github.com/runewarp/runewarp/releases/download/v0.5.0/runewarp-0.5.0-aarch64-apple-darwin.tar.gz"
        end
      RUBY
      assert_equal("0.5.0", Runewarp::Homebrew.extract_formula_version(nested_formula))
    end
  end
end
