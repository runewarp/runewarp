# frozen_string_literal: true

require_relative "support/test_helper"
require_relative "../lib/runewarp"
require "json"
require "socket"

class AurTest < Minitest::Test
  LINUX_X64_SHA = "a" * 64
  LINUX_ARM_SHA = "b" * 64
  RELEASE_COMMIT = "5521290417f9b67878738e1d965e569e0bac923e"

  EXPECTED_BIN_PKGBUILD = <<~'SH'
    # Maintainer: Runewarp Maintainers <maintainers@runewarp.com>
    # Contributor: dtcristo
    pkgname=runewarp-bin
    pkgver=0.3.0
    pkgrel=1
    pkgdesc='Ingress tunneling platform for exposing local services over outbound QUIC'
    arch=('x86_64' 'aarch64')
    url='https://runewarp.com'
    license=('Apache-2.0')
    depends=('glibc' 'gcc-libs')
    provides=('runewarp')
    conflicts=('runewarp' 'runewarp-git')
    source_x86_64=("https://github.com/runewarp/runewarp/releases/download/v0.3.0/runewarp-0.3.0-x86_64-unknown-linux-gnu.tar.gz")
    source_aarch64=("https://github.com/runewarp/runewarp/releases/download/v0.3.0/runewarp-0.3.0-aarch64-unknown-linux-gnu.tar.gz")
    sha256sums_x86_64=('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa')
    sha256sums_aarch64=('bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb')

    package() {
      cd "${srcdir}/runewarp-0.3.0-${CARCH}-unknown-linux-gnu"
      install -Dm755 runewarp "${pkgdir}/usr/bin/runewarp"
      install -Dm644 README.md "${pkgdir}/usr/share/doc/runewarp/README.md"
      install -Dm644 CHANGELOG.md "${pkgdir}/usr/share/doc/runewarp/CHANGELOG.md"
      install -Dm644 LICENSE "${pkgdir}/usr/share/licenses/runewarp/LICENSE"
      install -Dm644 systemd/runewarp-endpoint.service "${pkgdir}/usr/lib/systemd/system/runewarp-endpoint.service"
      install -Dm644 systemd/runewarp-relay.service "${pkgdir}/usr/lib/systemd/system/runewarp-relay.service"
    }
  SH

  EXPECTED_SOURCE_PKGBUILD = <<~'SH'
    # Maintainer: Runewarp Maintainers <maintainers@runewarp.com>
    # Contributor: dtcristo
    pkgname=runewarp
    pkgver=0.3.0
    pkgrel=1
    pkgdesc='Ingress tunneling platform for exposing local services over outbound QUIC'
    arch=('x86_64' 'aarch64')
    url='https://runewarp.com'
    license=('Apache-2.0')
    depends=('glibc' 'gcc-libs')
    makedepends=('cargo' 'git')
    conflicts=('runewarp-bin' 'runewarp-git')
    options=('!lto')
    source=("runewarp::git+https://github.com/runewarp/runewarp.git#commit=5521290417f9b67878738e1d965e569e0bac923e")
    sha256sums=('SKIP')

    prepare() {
      cd "${srcdir}/runewarp"
      export RUSTUP_TOOLCHAIN=stable
      cargo fetch --locked --target "$(rustc -vV | sed -n 's/host: //p')"
    }

    build() {
      cd "${srcdir}/runewarp"
      export RUSTUP_TOOLCHAIN=stable
      export CARGO_TARGET_DIR=target
      RUNEWARP_BUILD_COMMIT='5521290417f9b67878738e1d965e569e0bac923e' cargo build --frozen --release
    }

    check() {
      cd "${srcdir}/runewarp"
      ./target/release/runewarp --version
    }

    package() {
      cd "${srcdir}/runewarp"
      install -Dm755 target/release/runewarp "${pkgdir}/usr/bin/runewarp"
      install -Dm644 README.md "${pkgdir}/usr/share/doc/runewarp/README.md"
      install -Dm644 CHANGELOG.md "${pkgdir}/usr/share/doc/runewarp/CHANGELOG.md"
      install -Dm644 LICENSE "${pkgdir}/usr/share/licenses/runewarp/LICENSE"
      install -Dm644 packaging/systemd/runewarp-endpoint.service "${pkgdir}/usr/lib/systemd/system/runewarp-endpoint.service"
      install -Dm644 packaging/systemd/runewarp-relay.service "${pkgdir}/usr/lib/systemd/system/runewarp-relay.service"
    }
  SH

  # A release source from before the units existed: a 0.3.0 Cargo.toml and no packaging/systemd.
  def unit_less_release_source(dir)
    FileUtils.mkdir_p(dir)
    cargo_toml = File.read(File.join(REPO_ROOT, "Cargo.toml")).sub(/^version = "[^"]+"/, 'version = "0.3.0"')
    File.write(File.join(dir, "Cargo.toml"), cargo_toml)
    dir
  end

  def strip_unit_lines(pkgbuild)
    pkgbuild.lines.reject { |line| line.include?("systemd") }.join
  end

  # Manual Publish recovery renders from newer automation: the release source decides.
  def test_render_follows_the_unit_less_contract_of_an_older_release_source
    Dir.mktmpdir("aur-render-unit-less") do |dir|
      manifest = write_manifest(dir, version: "0.3.0")
      source = unit_less_release_source(File.join(dir, "source"))

      bin = Runewarp::Aur.render(
        package: "runewarp-bin", version: "0.3.0", manifest_path: manifest,
        url_base: "https://github.com/runewarp/runewarp/releases/download/v0.3.0/", repo_root: source
      )
      src = Runewarp::Aur.render(package: "runewarp", version: "0.3.0", commit: RELEASE_COMMIT, repo_root: source)

      assert_equal(strip_unit_lines(EXPECTED_BIN_PKGBUILD), bin)
      assert_equal(strip_unit_lines(EXPECTED_SOURCE_PKGBUILD), src)
    end
  end

  def test_render_rejects_a_release_source_missing_either_unit
    Dir.mktmpdir("aur-render-partial") do |dir|
      source = unit_less_release_source(File.join(dir, "source"))
      FileUtils.mkdir_p(File.join(source, "packaging", "systemd"))
      FileUtils.cp(File.join(REPO_ROOT, "packaging", "systemd", "runewarp-relay.service"), File.join(source, "packaging", "systemd"))

      error = assert_raises(Runewarp::Error) do
        Runewarp::Aur.render(package: "runewarp", version: "0.3.0", commit: RELEASE_COMMIT, repo_root: source)
      end
      assert_includes(error.message, "packaging/systemd is missing runewarp-endpoint.service")
    end
  end

  def write_manifest(dir, version:, linux_x64: LINUX_X64_SHA, linux_arm: LINUX_ARM_SHA)
    path = File.join(dir, "runewarp-#{version}-sha256sums.txt")
    lines = []
    lines << "#{'1' * 64}  runewarp-#{version}-aarch64-apple-darwin.tar.gz"
    lines << "#{linux_arm}  runewarp-#{version}-aarch64-unknown-linux-gnu.tar.gz" if linux_arm
    lines << "#{linux_x64}  runewarp-#{version}-x86_64-unknown-linux-gnu.tar.gz" if linux_x64
    File.write(path, "#{lines.sort.join("\n")}\n", encoding: "utf-8")
    path
  end

  def test_render_runewarp_bin_matches_golden_pkgbuild
    Dir.mktmpdir("aur-render-bin") do |dir|
      manifest = write_manifest(dir, version: "0.3.0")

      rendered = Runewarp::Aur.render(
        package: "runewarp-bin",
        version: "0.3.0",
        manifest_path: manifest,
        url_base: "https://github.com/runewarp/runewarp/releases/download/v0.3.0/",
        repo_root: REPO_ROOT
      )

      assert_equal(EXPECTED_BIN_PKGBUILD, rendered)
    end
  end

  def test_render_runewarp_source_matches_golden_pkgbuild
    rendered = Runewarp::Aur.render(
      package: "runewarp",
      version: "0.3.0",
      commit: RELEASE_COMMIT,
      repo_root: REPO_ROOT
    )

    assert_equal(EXPECTED_SOURCE_PKGBUILD, rendered)
  end

  def test_render_supports_dev_version_custom_contributor_pkgrel_and_local_urls
    Dir.mktmpdir("aur-render-dev") do |dir|
      manifest = write_manifest(dir, version: "0.4.0-dev")

      bin_rendered = Runewarp::Aur.render(
        package: "runewarp-bin",
        version: "0.4.0-dev",
        pkgrel: 2,
        contributor: "runewarp",
        manifest_path: manifest,
        url_base: "file:///tmp/dist/",
        repo_root: REPO_ROOT
      )

      assert_includes(bin_rendered, "# Contributor: runewarp\n")
      assert_includes(bin_rendered, "pkgver=0.4.0dev\n")
      assert_includes(bin_rendered, "pkgrel=2\n")
      assert_includes(bin_rendered, 'source_x86_64=("file:///tmp/dist/runewarp-0.4.0-dev-x86_64-unknown-linux-gnu.tar.gz")')
      assert_includes(bin_rendered, 'cd "${srcdir}/runewarp-0.4.0-dev-${CARCH}-unknown-linux-gnu"')

      src_rendered = Runewarp::Aur.render(
        package: "runewarp",
        version: "0.4.0-dev",
        pkgrel: 3,
        contributor: "runewarp",
        commit: RELEASE_COMMIT,
        git_url: "file:///tmp/repo",
        repo_root: REPO_ROOT
      )

      assert_includes(src_rendered, "# Contributor: runewarp\n")
      assert_includes(src_rendered, "pkgver=0.4.0dev\n")
      assert_includes(src_rendered, "pkgrel=3\n")
      assert_includes(src_rendered, "source=(\"runewarp::git+file:///tmp/repo#commit=#{RELEASE_COMMIT}\")")
    end
  end

  def test_render_rejects_invalid_inputs
    Dir.mktmpdir("aur-render-invalid") do |dir|
      manifest = write_manifest(dir, version: "0.3.0")
      missing_arm = write_manifest(dir, version: "0.3.0", linux_arm: nil)

      assert_raises(Runewarp::Error) do
        Runewarp::Aur.render(package: "runewarp-git", version: "0.3.0", repo_root: REPO_ROOT)
      end

      err = assert_raises(Runewarp::Error) do
        Runewarp::Aur.render(package: "runewarp-bin", version: "0.3.0", manifest_path: missing_arm, url_base: "https://example.invalid", repo_root: REPO_ROOT)
      end
      assert_includes(err.message, "aarch64-unknown-linux-gnu")

      err = assert_raises(Runewarp::Error) do
        Runewarp::Aur.render(package: "runewarp", version: "0.3.0", commit: "not-a-sha", repo_root: REPO_ROOT)
      end
      assert_includes(err.message, "40-character")

      assert_raises(Runewarp::Error) do
        Runewarp::Aur.render(package: "runewarp-bin", version: "0.3.0", pkgrel: 0, manifest_path: manifest, url_base: "https://example.invalid", repo_root: REPO_ROOT)
      end
    end
  end

  def test_render_entrypoint_writes_pkgbuild_to_stdout_and_file
    Dir.mktmpdir("aur-render-cli") do |dir|
      manifest = write_manifest(dir, version: "0.3.0")
      out_path = File.join(dir, "runewarp-bin", "PKGBUILD")

      stdout_result = run_command(
        ruby_script("scripts", "render-aur-package"),
        "--package", "runewarp-bin",
        "--version", "0.3.0",
        "--manifest", manifest,
        "--url-base", "https://github.com/runewarp/runewarp/releases/download/v0.3.0"
      )
      assert(stdout_result.success?, stdout_result.stderr)
      assert_equal(EXPECTED_BIN_PKGBUILD, stdout_result.stdout)

      file_result = run_command(
        ruby_script("scripts", "render-aur-package"),
        "--package", "runewarp",
        "--version", "0.3.0",
        "--commit", RELEASE_COMMIT,
        "--out", out_path
      )
      assert(file_result.success?, file_result.stderr)
      assert_equal(EXPECTED_SOURCE_PKGBUILD, File.read(out_path, encoding: "utf-8"))
      assert_includes(file_result.stderr, "==> Rendering AUR PKGBUILD")
    end
  end

  FAKE_MAKEPKG = <<~'RUBY'
    #!/usr/bin/env ruby
    unless ARGV == ["--printsrcinfo"]
      warn("fake makepkg only supports --printsrcinfo, got #{ARGV.inspect}")
      exit 1
    end
    if ENV.key?("AUR_SSH_PRIVATE_KEY")
      warn("AUR_SSH_PRIVATE_KEY leaked into makepkg environment")
      exit 1
    end

    pkgbuild = File.read("PKGBUILD", encoding: "utf-8")
    pkgname = pkgbuild[/^pkgname=(\S+)/, 1]
    pkgver = pkgbuild[/^pkgver=(\S+)/, 1]
    pkgrel = pkgbuild[/^pkgrel=(\S+)/, 1]
    pkgdesc = pkgbuild[/^pkgdesc='([^']*)'/, 1]
    url = pkgbuild[/^url='([^']*)'/, 1]
    puts "pkgbase = #{pkgname}"
    puts "\tpkgdesc = #{pkgdesc}"
    puts "\tpkgver = #{pkgver}"
    puts "\tpkgrel = #{pkgrel}"
    puts "\turl = #{url}"
    puts ""
    puts "pkgname = #{pkgname}"
  RUBY

  def with_fake_makepkg
    Dir.mktmpdir("fake-makepkg") do |bin_dir|
      makepkg = File.join(bin_dir, "makepkg")
      File.write(makepkg, FAKE_MAKEPKG, encoding: "utf-8")
      File.chmod(0o755, makepkg)
      original_path = ENV.fetch("PATH")
      ENV["PATH"] = "#{bin_dir}:#{original_path}"
      begin
        yield bin_dir
      ensure
        ENV["PATH"] = original_path
      end
    end
  end

  def create_bare_aur_repo(dir, name: "runewarp-bin")
    bare = File.join(dir, "#{name}.git")
    system("git", "init", "--bare", "-q", "-b", "master", bare, exception: true)
    bare
  end

  def git_out(repo, *args)
    result = run_command("git", "-C", repo, *args)
    assert(result.success?, "git #{args.join(' ')} failed: #{result.stderr}")
    result.stdout.strip
  end

  def stub_rpc(results: nil, type: "multiinfo", error: nil)
    lambda do |uri|
      assert_includes(uri.to_s, "arg%5B%5D=")
      payload = { "version" => 5, "type" => type, "resultcount" => Array(results).length, "results" => Array(results) }
      payload["error"] = error if error
      JSON.generate(payload)
    end
  end

  def with_http_rpc_server(response_body)
    server = TCPServer.new("127.0.0.1", 0)
    port = server.addr[1]
    thread = Thread.new do
      loop do
        client = server.accept
        begin
          _request_line = client.gets
          while (line = client.gets) && line != "\r\n"
            # drain headers
          end
          client.write("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: #{response_body.bytesize}\r\nConnection: close\r\n\r\n#{response_body}")
        ensure
          client.close
        end
      end
    rescue IOError
      nil
    end
    yield "http://127.0.0.1:#{port}/rpc/v5/info"
  ensure
    server&.close
    thread&.kill
  end

  def test_pinned_ssh_host_key_matches_expected_ed25519_fingerprint
    assert_equal(
      "SHA256:RFzBCUItH9LZS0cKB5UE6ceAYhBD5C8GeOBip8Z11+4",
      Runewarp::Aur.host_key_fingerprint(Runewarp::Aur::AUR_SSH_HOST_KEY)
    )
    assert_equal(Runewarp::Aur::AUR_SSH_HOST_KEY_FINGERPRINT, Runewarp::Aur.host_key_fingerprint)

    err = assert_raises(Runewarp::Error) do
      Runewarp::Aur.verify_host_key!("aur.archlinux.org ssh-ed25519 AAAA")
    end
    assert_includes(err.message, "fingerprint")

    Dir.mktmpdir("aur-ssh-env") do |dir|
      env = Runewarp::Aur.build_ssh_env(dir, private_key: "-----BEGIN OPENSSH PRIVATE KEY-----\ntest\n-----END OPENSSH PRIVATE KEY-----")
      cmd = env.fetch("GIT_SSH_COMMAND")
      assert_includes(cmd, "-F /dev/null")
      assert_includes(cmd, "GlobalKnownHostsFile=/dev/null")
      assert_includes(cmd, "HostKeyAlgorithms=ssh-ed25519")
      assert_includes(cmd, "StrictHostKeyChecking=yes")
      assert_includes(cmd, "IdentitiesOnly=yes")
      assert_includes(cmd, "BatchMode=yes")
      known_hosts = File.join(dir, "known_hosts")
      assert_includes(cmd, "UserKnownHostsFile=#{known_hosts}")
      assert_equal("#{Runewarp::Aur::AUR_SSH_HOST_KEY}\n", File.read(known_hosts, encoding: "utf-8"))
      assert_equal(0o600, File.stat(known_hosts).mode & 0o777)
      assert_equal(0o600, File.stat(File.join(dir, "aur_id_key")).mode & 0o777)

      # Verify effective OpenSSH client resolution ignores ambient config and global known hosts.
      ssh_args = Shellwords.split(cmd)[1..]
      effective = run_command("ssh", "-G", *ssh_args, "aur@aur.archlinux.org")
      assert(effective.success?, effective.stderr)
      assert_match(/^stricthostkeychecking (?:yes|true)$/, effective.stdout)
      assert_includes(effective.stdout, "identitiesonly yes\n")
      assert_includes(effective.stdout, "batchmode yes\n")
      assert_includes(effective.stdout, "globalknownhostsfile /dev/null\n")
      assert_includes(effective.stdout, "userknownhostsfile #{known_hosts}\n")
      assert_includes(effective.stdout, "hostkeyalgorithms ssh-ed25519\n")

      assert_raises(Runewarp::Error) { Runewarp::Aur.build_ssh_env(dir, private_key: "") }
    end

    # Verify temporary SSH key directory is deleted once with_git_ssh_env returns.
    key_file_path = nil
    Runewarp::Aur.with_git_ssh_env("ssh://aur@aur.archlinux.org/runewarp-bin.git", private_key: "-----BEGIN OPENSSH PRIVATE KEY-----\ntest\n-----END OPENSSH PRIVATE KEY-----") do |env|
      cmd_tokens = Shellwords.split(env.fetch("GIT_SSH_COMMAND"))
      key_file_path = cmd_tokens[cmd_tokens.index("-i") + 1]
      assert(File.file?(key_file_path))
    end
    refute(File.exist?(key_file_path), "temporary SSH key file must be removed after git SSH command")
  end

  def test_alpm_version_ordering_matches_pacman_vercmp_and_epoch
    assert_operator(Runewarp::Aur.alpm_vercmp("1.0.0.a", "1.0.0"), :>, 0)
    assert_operator(Runewarp::Aur.alpm_vercmp("1.0.0", "1.0.0.a"), :<, 0)
    assert_operator(Runewarp::Aur.alpm_vercmp("0.4.0", "0.4.+"), :>, 0)
    assert_operator(Runewarp::Aur.alpm_vercmp("0.4.+", "0.4.0"), :<, 0)
    assert_operator(Runewarp::Aur.alpm_vercmp("1.0.0", "1.."), :>, 0)
    assert_operator(Runewarp::Aur.alpm_vercmp("1..", "1.0.0"), :<, 0)
    assert_operator(Runewarp::Aur.alpm_vercmp("1:0.1.0", "2.0.0"), :>, 0)
    assert_operator(Runewarp::Aur.alpm_vercmp("2.0.0", "1:0.1.0"), :<, 0)
    assert_operator(Runewarp::Aur.alpm_vercmp("0.4.0dev", "0.3.0"), :>, 0)
    assert_operator(Runewarp::Aur.alpm_vercmp("0.4.0", "0.4.0dev"), :>, 0)
    assert_equal(0, Runewarp::Aur.alpm_vercmp("0.3.0", "0.3.0"))
  end

  def test_preflight_ownership_enforces_maintainer_and_allow_create
    absent_rpc = stub_rpc(results: [])
    err = assert_raises(Runewarp::Error) do
      Runewarp::Aur.preflight_ownership!(package: "runewarp-bin", aur_account: "dtcristo", allow_create: false, rpc_fetcher: absent_rpc)
    end
    assert_includes(err.message, "--allow-create")

    allowed = Runewarp::Aur.preflight_ownership!(package: "runewarp-bin", aur_account: "dtcristo", allow_create: true, rpc_fetcher: absent_rpc)
    assert_equal(:absent, allowed[:status])

    wrong_rpc = stub_rpc(results: [{ "Name" => "runewarp-bin", "Maintainer" => "someone-else", "Version" => "0.3.0-1" }])
    [false, true].each do |allow_create|
      err = assert_raises(Runewarp::Error) do
        Runewarp::Aur.preflight_ownership!(package: "runewarp-bin", aur_account: "dtcristo", allow_create: allow_create, rpc_fetcher: wrong_rpc)
      end
      assert_includes(err.message, "someone-else")
      assert_includes(err.message, "dtcristo")
    end

    owned_rpc = stub_rpc(results: [{ "Name" => "runewarp-bin", "Maintainer" => "runewarp", "Version" => "0.3.0-1" }])
    owned = Runewarp::Aur.preflight_ownership!(package: "runewarp-bin", aur_account: "runewarp", allow_create: false, rpc_fetcher: owned_rpc)
    assert_equal(:owned, owned[:status])
    assert_equal("runewarp", owned[:maintainer])

    error_rpc = stub_rpc(type: "error", error: "Incorrect request type specified.")
    err = assert_raises(Runewarp::Error) do
      Runewarp::Aur.preflight_ownership!(package: "runewarp-bin", aur_account: "dtcristo", allow_create: false, rpc_fetcher: error_rpc)
    end
    assert_includes(err.message, "Incorrect request type")
  end

  def test_publish_dry_run_initial_create_unchanged_pkgrel_bump_and_downgrade_refusal
    with_fake_makepkg do
      Dir.mktmpdir("aur-publish") do |dir|
        bare = create_bare_aur_repo(dir, name: "runewarp-bin")
        manifest_030 = write_manifest(dir, version: "0.3.0")
        alt_dir = File.join(dir, "alt")
        FileUtils.mkdir_p(alt_dir)
        manifest_030_alt = write_manifest(alt_dir, version: "0.3.0", linux_x64: "c" * 64)
        manifest_040 = write_manifest(dir, version: "0.4.0", linux_x64: "d" * 64, linux_arm: "e" * 64)
        manifest_029 = write_manifest(dir, version: "0.2.9")

        absent_rpc = stub_rpc(results: [])
        owned_rpc = stub_rpc(results: [{ "Name" => "runewarp-bin", "Maintainer" => "dtcristo", "Version" => "0.3.0-1" }])

        # 1. Dry run on empty repo with allow_create does not push
        dry = Runewarp::Aur.publish!(
          package: "runewarp-bin",
          version: "0.3.0",
          manifest_path: manifest_030,
          url_base: "https://github.com/runewarp/runewarp/releases/download/v0.3.0",
          remote_url: bare,
          allow_create: true,
          dry_run: true,
          repo_root: REPO_ROOT,
          rpc_fetcher: absent_rpc
        )
        assert_equal(:dry_run, dry[:status])
        assert_equal(1, dry[:pkgrel])
        refute(run_command("git", "-C", bare, "rev-parse", "--verify", "refs/heads/master").success?)

        # 2. Real initial push creates master with PKGBUILD and .SRCINFO
        created = Runewarp::Aur.publish!(
          package: "runewarp-bin",
          version: "0.3.0",
          manifest_path: manifest_030,
          url_base: "https://github.com/runewarp/runewarp/releases/download/v0.3.0",
          remote_url: bare,
          allow_create: true,
          dry_run: false,
          repo_root: REPO_ROOT,
          rpc_fetcher: absent_rpc
        )
        assert_equal(:created, created[:status])
        assert_equal(1, created[:pkgrel])
        first_sha = git_out(bare, "rev-parse", "refs/heads/master")
        assert_equal("Runewarp Maintainers <maintainers@runewarp.com>", git_out(bare, "log", "-1", "--format=%an <%ae>", "master"))
        assert_equal(%w[.SRCINFO PKGBUILD], git_out(bare, "ls-tree", "--name-only", "master").lines.map(&:strip).sort)
        assert_equal(EXPECTED_BIN_PKGBUILD, git_out(bare, "show", "master:PKGBUILD") + "\n")
        assert_includes(git_out(bare, "show", "master:.SRCINFO"), "pkgrel = 1")

        # 3. Unchanged re-publish is a no-op
        unchanged = Runewarp::Aur.publish!(
          package: "runewarp-bin",
          version: "0.3.0",
          manifest_path: manifest_030,
          url_base: "https://github.com/runewarp/runewarp/releases/download/v0.3.0",
          remote_url: bare,
          allow_create: false,
          dry_run: false,
          repo_root: REPO_ROOT,
          rpc_fetcher: owned_rpc
        )
        assert_equal(:unchanged, unchanged[:status])
        assert_equal(first_sha, git_out(bare, "rev-parse", "refs/heads/master"))

        # 4. Same-version packaging-only change bumps pkgrel to 2 and updates .SRCINFO
        bumped = Runewarp::Aur.publish!(
          package: "runewarp-bin",
          version: "0.3.0",
          manifest_path: manifest_030_alt,
          url_base: "https://github.com/runewarp/runewarp/releases/download/v0.3.0",
          remote_url: bare,
          allow_create: false,
          dry_run: false,
          repo_root: REPO_ROOT,
          rpc_fetcher: owned_rpc
        )
        assert_equal(:updated, bumped[:status])
        assert_equal(2, bumped[:pkgrel])
        assert_includes(git_out(bare, "show", "master:PKGBUILD"), "pkgrel=2\n")
        assert_includes(git_out(bare, "show", "master:.SRCINFO"), "pkgrel = 2")

        # 5. Unexpected tracked file (with tab to exercise git ls-files -z) fails closed without deleting it
        scratch = File.join(dir, "scratch")
        system("git", "clone", "-q", bare, scratch, exception: true)
        tab_file = "my\textra.patch"
        File.write(File.join(scratch, tab_file), "keep\n", encoding: "utf-8")
        system("git", "-C", scratch, "-c", "user.name=Test", "-c", "user.email=t@e.com", "add", tab_file, exception: true)
        system("git", "-C", scratch, "-c", "user.name=Test", "-c", "user.email=t@e.com", "commit", "-q", "-m", "add extra", exception: true)
        system("git", "-C", scratch, "push", "-q", "origin", "master", exception: true)
        sha_with_extra = git_out(bare, "rev-parse", "refs/heads/master")

        err = assert_raises(Runewarp::Error) do
          Runewarp::Aur.publish!(
            package: "runewarp-bin",
            version: "0.3.0",
            manifest_path: manifest_030_alt,
            url_base: "https://github.com/runewarp/runewarp/releases/download/v0.3.0",
            remote_url: bare,
            allow_create: false,
            dry_run: false,
            repo_root: REPO_ROOT,
            rpc_fetcher: owned_rpc
          )
        end
        assert_includes(err.message, tab_file)
        assert_equal(sha_with_extra, git_out(bare, "rev-parse", "refs/heads/master"))

        # Clean up extra file so subsequent version upgrade/downgrade checks proceed
        system("git", "-C", scratch, "rm", "-q", tab_file, exception: true)
        system("git", "-C", scratch, "-c", "user.name=Test", "-c", "user.email=t@e.com", "commit", "-q", "-m", "remove extra", exception: true)
        system("git", "-C", scratch, "push", "-q", "origin", "master", exception: true)

        # 6. Higher version resets pkgrel to 1
        upgraded = Runewarp::Aur.publish!(
          package: "runewarp-bin",
          version: "0.4.0",
          manifest_path: manifest_040,
          url_base: "https://github.com/runewarp/runewarp/releases/download/v0.4.0",
          remote_url: bare,
          allow_create: false,
          dry_run: false,
          repo_root: REPO_ROOT,
          rpc_fetcher: owned_rpc
        )
        assert_equal(:updated, upgraded[:status])
        assert_equal(1, upgraded[:pkgrel])
        sha_040 = git_out(bare, "rev-parse", "refs/heads/master")
        assert_includes(git_out(bare, "show", "master:PKGBUILD"), "pkgver=0.4.0\npkgrel=1\n")

        # 7. Lower version (and higher epoch) refused in both dry-run and real mode
        [true, false].each do |dry_run|
          err = assert_raises(Runewarp::Error) do
            Runewarp::Aur.publish!(
              package: "runewarp-bin",
              version: "0.2.9",
              manifest_path: manifest_029,
              url_base: "https://github.com/runewarp/runewarp/releases/download/v0.2.9",
              remote_url: bare,
              allow_create: false,
              dry_run: dry_run,
              repo_root: REPO_ROOT,
              rpc_fetcher: owned_rpc
            )
          end
          assert_includes(err.message, "0.2.9")
          assert_includes(err.message, "0.4.0")
        end
        assert_equal(sha_040, git_out(bare, "rev-parse", "refs/heads/master"))

        # Indented epoch=1 in existing PKGBUILD blocks epoch-0 publish even with numerically higher pkgver
        system("git", "-C", scratch, "pull", "-q", "origin", "master", exception: true)
        pkgbuild_path = File.join(scratch, "PKGBUILD")
        File.write(pkgbuild_path, File.read(pkgbuild_path, encoding: "utf-8").sub("pkgver=0.4.0\n", "  epoch=1\npkgver=0.1.0\n"), encoding: "utf-8")
        system("git", "-C", scratch, "-c", "user.name=Test", "-c", "user.email=t@e.com", "add", "PKGBUILD", exception: true)
        system("git", "-C", scratch, "-c", "user.name=Test", "-c", "user.email=t@e.com", "commit", "-q", "-m", "set epoch", exception: true)
        system("git", "-C", scratch, "push", "-q", "origin", "master", exception: true)

        epoch_err = assert_raises(Runewarp::Error) do
          Runewarp::Aur.publish!(
            package: "runewarp-bin",
            version: "0.4.0",
            manifest_path: manifest_040,
            url_base: "https://github.com/runewarp/runewarp/releases/download/v0.4.0",
            remote_url: bare,
            allow_create: false,
            dry_run: true,
            repo_root: REPO_ROOT,
            rpc_fetcher: owned_rpc
          )
        end
        assert_includes(epoch_err.message, "1:0.1.0")
      end
    end
  end

  def test_publish_entrypoint_runs_rpc_preflight_dry_run_and_push
    with_fake_makepkg do
      Dir.mktmpdir("aur-publish-cli") do |dir|
        bare = create_bare_aur_repo(dir, name: "runewarp")
        rpc_body = JSON.generate(
          "version" => 5,
          "type" => "multiinfo",
          "resultcount" => 0,
          "results" => []
        )

        with_http_rpc_server(rpc_body) do |rpc_url|
          # Absent without --allow-create fails
          denied = run_command(
            ruby_script("scripts", "publish-aur-package"),
            "--package", "runewarp",
            "--version", "0.3.0",
            "--commit", RELEASE_COMMIT,
            "--remote-url", bare,
            "--rpc-url", rpc_url,
            "--dry-run"
          )
          refute(denied.success?)
          assert_includes(denied.stderr, "--allow-create")

          # Dry run with --allow-create succeeds without pushing
          dry = run_command(
            ruby_script("scripts", "publish-aur-package"),
            "--package", "runewarp",
            "--version", "0.3.0",
            "--commit", RELEASE_COMMIT,
            "--remote-url", bare,
            "--rpc-url", rpc_url,
            "--allow-create",
            "--dry-run"
          )
          assert(dry.success?, dry.stderr)
          assert_includes(dry.stderr, "==> Publishing AUR package runewarp")
          assert_includes(dry.stderr, "Dry run")
          refute(run_command("git", "-C", bare, "rev-parse", "--verify", "refs/heads/master").success?)

          # Real push with --allow-create pushes master and strips AUR_SSH_PRIVATE_KEY from makepkg env
          real = run_command(
            ruby_script("scripts", "publish-aur-package"),
            "--package", "runewarp",
            "--version", "0.3.0",
            "--commit", RELEASE_COMMIT,
            "--remote-url", bare,
            "--rpc-url", rpc_url,
            "--allow-create",
            env: { "AUR_SSH_PRIVATE_KEY" => "should-not-leak-to-makepkg" }
          )
          assert(real.success?, real.stderr)
          assert_includes(real.stderr, "done:")
          assert(run_command("git", "-C", bare, "rev-parse", "--verify", "refs/heads/master").success?)
          assert_equal(EXPECTED_SOURCE_PKGBUILD, git_out(bare, "show", "master:PKGBUILD") + "\n")
        end
      end
    end
  end

  def test_runewarp_git_static_recipe_metadata_and_srcinfo
    pkgbuild_path = File.join(REPO_ROOT, "packaging", "aur", "runewarp-git", "PKGBUILD")
    srcinfo_path = File.join(REPO_ROOT, "packaging", "aur", "runewarp-git", ".SRCINFO")
    assert(File.file?(pkgbuild_path), "missing packaging/aur/runewarp-git/PKGBUILD")
    assert(File.file?(srcinfo_path), "missing packaging/aur/runewarp-git/.SRCINFO")

    pkgbuild = File.read(pkgbuild_path, encoding: "utf-8")
    srcinfo = File.read(srcinfo_path, encoding: "utf-8")

    assert_includes(pkgbuild, "# Maintainer: Runewarp Maintainers <maintainers@runewarp.com>\n")
    assert_includes(pkgbuild, "# Contributor: dtcristo\n")
    assert_includes(pkgbuild, "pkgname=runewarp-git\n")
    assert_includes(pkgbuild, "arch=('x86_64' 'aarch64')\n")
    assert_includes(pkgbuild, "url='https://runewarp.com'\n")
    assert_includes(pkgbuild, "license=('Apache-2.0')\n")
    assert_includes(pkgbuild, "depends=('glibc' 'gcc-libs')\n")
    assert_includes(pkgbuild, "makedepends=('cargo' 'git')\n")
    assert_includes(pkgbuild, "provides=('runewarp')\n")
    assert_includes(pkgbuild, "conflicts=('runewarp' 'runewarp-bin')\n")
    assert_includes(pkgbuild, "options=('!lto')\n")
    assert_includes(pkgbuild, 'source=("runewarp::git+https://github.com/runewarp/runewarp.git#branch=main")')
    assert_includes(pkgbuild, "sha256sums=('SKIP')\n")
    assert_includes(pkgbuild, 'RUNEWARP_BUILD_COMMIT="$(git rev-parse HEAD)" cargo build --frozen --release')
    refute_includes(pkgbuild, "git describe", "runewarp-git pkgver() must not depend on git describe")
    %w[runewarp-endpoint.service runewarp-relay.service].each do |unit|
      assert_includes(pkgbuild, %(install -Dm644 packaging/systemd/#{unit} "${pkgdir}/usr/lib/systemd/system/#{unit}"\n))
    end

    assert_includes(srcinfo, "pkgbase = runewarp-git\n")
    assert_includes(srcinfo, "\tprovides = runewarp\n")
    assert_includes(srcinfo, "\tconflicts = runewarp\n")
    assert_includes(srcinfo, "\tconflicts = runewarp-bin\n")
    assert_includes(srcinfo, "\tmakedepends = cargo\n")
    assert_includes(srcinfo, "\tmakedepends = git\n")
    assert_includes(srcinfo, "\tdepends = glibc\n")
    assert_includes(srcinfo, "\tdepends = gcc-libs\n")
    assert_includes(srcinfo, "\toptions = !lto\n")
    assert_includes(srcinfo, "\tsource = runewarp::git+https://github.com/runewarp/runewarp.git#branch=main\n")
    assert_includes(srcinfo, "\tsha256sums = SKIP\n")
    assert_includes(srcinfo, "pkgname = runewarp-git\n")

    assert_equal(
      Runewarp::Aur.extract_pkgbuild_version(pkgbuild),
      Runewarp::Aur.extract_srcinfo_version(srcinfo)
    )
  end

  def test_runewarp_git_pkgver_stays_monotonic_across_tag_delete_and_recreate
    pkgbuild_path = File.join(REPO_ROOT, "packaging", "aur", "runewarp-git", "PKGBUILD")
    assert(File.file?(pkgbuild_path), "missing packaging/aur/runewarp-git/PKGBUILD")

    Dir.mktmpdir("aur-git-pkgver") do |dir|
      repo = File.join(dir, "runewarp")
      FileUtils.mkdir_p(repo)
      system("git", "-C", repo, "init", "-q", "-b", "main", exception: true)
      git_env = {
        "GIT_AUTHOR_NAME" => "Test",
        "GIT_AUTHOR_EMAIL" => "test@example.com",
        "GIT_COMMITTER_NAME" => "Test",
        "GIT_COMMITTER_EMAIL" => "test@example.com"
      }

      commit_version = lambda do |cargo_version, msg|
        File.write(
          File.join(repo, "Cargo.toml"),
          "[package]\nname = \"runewarp\"\nversion = \"#{cargo_version}\"\n\n[dependencies]\nfoo = { version = \"9.9.9\" }\n",
          encoding: "utf-8"
        )
        system(git_env, "git", "-C", repo, "add", "Cargo.toml", exception: true)
        system(git_env, "git", "-C", repo, "commit", "-q", "--allow-empty", "-m", msg, exception: true)
      end

      eval_pkgver = lambda do
        result = run_command(
          "bash", "-euo", "pipefail", "-c",
          'srcdir="$1"; source "$2"; pkgver',
          "--", dir, pkgbuild_path
        )
        assert(result.success?, "pkgver() failed: #{result.stderr}")
        result.stdout.strip
      end

      versions = []

      # Commit 1: untagged 0.3.0
      commit_version.call("0.3.0", "release 0.3.0")
      v1 = eval_pkgver.call
      assert_match(/\A0\.3\.0\.r1\.g[0-9a-f]{7}\z/, v1)
      versions << v1

      # Commit 2: rollover to 0.4.0-dev, no tags
      commit_version.call("0.4.0-dev", "start 0.4.0-dev")
      v2 = eval_pkgver.call
      assert_match(/\A0\.4\.0dev\.r2\.g[0-9a-f]{7}\z/, v2)
      versions << v2

      # Commit 3: create candidate tag v0.4.0
      commit_version.call("0.4.0-dev", "prep candidate")
      system(git_env, "git", "-C", repo, "tag", "-a", "v0.4.0", "-m", "candidate 1", exception: true)
      v3_tagged = eval_pkgver.call
      assert_match(/\A0\.4\.0dev\.r3\.g[0-9a-f]{7}\z/, v3_tagged)
      versions << v3_tagged

      # Delete candidate tag on same commit: pkgver must be identical
      system("git", "-C", repo, "tag", "-d", "v0.4.0", exception: true)
      v3_untagged = eval_pkgver.call
      assert_equal(v3_tagged, v3_untagged)

      # Commit 4: fix after deleting candidate tag, recreate v0.4.0 on later commit
      commit_version.call("0.4.0-dev", "fix candidate")
      system(git_env, "git", "-C", repo, "tag", "-a", "v0.4.0", "-m", "candidate 2", exception: true)
      v4 = eval_pkgver.call
      assert_match(/\A0\.4\.0dev\.r4\.g[0-9a-f]{7}\z/, v4)
      versions << v4

      # Commit 5: stable 0.4.0
      commit_version.call("0.4.0", "release 0.4.0")
      v5 = eval_pkgver.call
      assert_match(/\A0\.4\.0\.r5\.g[0-9a-f]{7}\z/, v5)
      versions << v5

      # Commit 6: next -dev rollover 0.5.0-dev
      commit_version.call("0.5.0-dev", "start 0.5.0-dev")
      v6 = eval_pkgver.call
      assert_match(/\A0\.5\.0dev\.r6\.g[0-9a-f]{7}\z/, v6)
      versions << v6

      versions.each_cons(2) do |prev_ver, next_ver|
        cmp = Runewarp::Aur.compare_versions(next_ver, prev_ver)
        assert_operator(cmp, :>, 0, "expected #{next_ver} > #{prev_ver} under vercmp")
      end
    end
  end

  def test_publish_runewarp_git_skips_when_absent_and_handles_create_unchanged_pkgrel_bump_and_downgrade
    with_fake_makepkg do
      Dir.mktmpdir("aur-publish-git") do |dir|
        bare = create_bare_aur_repo(dir, name: "runewarp-git")
        absent_rpc = lambda do |_uri|
          JSON.generate("version" => 5, "type" => "multiinfo", "resultcount" => 0, "results" => [])
        end
        owned_rpc = lambda do |_uri|
          JSON.generate(
            "version" => 5,
            "type" => "multiinfo",
            "resultcount" => 1,
            "results" => [{ "Name" => "runewarp-git", "Maintainer" => "dtcristo", "Version" => "0.3.0.r0.g0000000-1" }]
          )
        end

        # 1. With skip_if_absent: true, absent package skips cleanly without touching remote
        skipped = Runewarp::Aur.publish!(
          package: "runewarp-git",
          remote_url: bare,
          skip_if_absent: true,
          repo_root: REPO_ROOT,
          rpc_fetcher: absent_rpc
        )
        assert_equal(:skipped_absent, skipped[:status])
        refute(run_command("git", "-C", bare, "rev-parse", "--verify", "refs/heads/master").success?)

        # 2. Combining allow_create and skip_if_absent is rejected, and skip_if_absent is rejected for release packages
        assert_raises(Runewarp::Error) do
          Runewarp::Aur.publish!(
            package: "runewarp-git",
            remote_url: bare,
            allow_create: true,
            skip_if_absent: true,
            repo_root: REPO_ROOT,
            rpc_fetcher: absent_rpc
          )
        end

        non_static_err = assert_raises(Runewarp::Error) do
          Runewarp::Aur.publish!(
            package: "runewarp-bin",
            version: "0.3.0",
            remote_url: bare,
            skip_if_absent: true,
            repo_root: REPO_ROOT,
            rpc_fetcher: absent_rpc
          )
        end
        assert_includes(non_static_err.message, "static AUR packages")

        # Owned RPC with an unexpectedly empty bare repo refuses initial create without allow_create
        empty_err = assert_raises(Runewarp::Error) do
          Runewarp::Aur.publish!(
            package: "runewarp-git",
            remote_url: bare,
            skip_if_absent: true,
            repo_root: REPO_ROOT,
            rpc_fetcher: owned_rpc
          )
        end
        assert_includes(empty_err.message, "empty")
        refute(run_command("git", "-C", bare, "rev-parse", "--verify", "refs/heads/master").success?)

        # 3. Initial go-live with allow_create copies static PKGBUILD + .SRCINFO verbatim
        created = Runewarp::Aur.publish!(
          package: "runewarp-git",
          remote_url: bare,
          allow_create: true,
          repo_root: REPO_ROOT,
          rpc_fetcher: absent_rpc
        )
        assert_equal(:created, created[:status])
        assert_equal(1, created[:pkgrel])
        sha_initial = git_out(bare, "rev-parse", "refs/heads/master")
        static_pkgbuild = File.read(File.join(REPO_ROOT, "packaging", "aur", "runewarp-git", "PKGBUILD"), encoding: "utf-8")
        static_srcinfo = File.read(File.join(REPO_ROOT, "packaging", "aur", "runewarp-git", ".SRCINFO"), encoding: "utf-8")
        assert_equal(static_pkgbuild, git_out(bare, "show", "master:PKGBUILD") + "\n")
        assert_equal(static_srcinfo, git_out(bare, "show", "master:.SRCINFO") + "\n")

        # 4. Repeating publish with unchanged static recipe skips commit/push
        unchanged = Runewarp::Aur.publish!(
          package: "runewarp-git",
          remote_url: bare,
          skip_if_absent: true,
          repo_root: REPO_ROOT,
          rpc_fetcher: owned_rpc
        )
        assert_equal(:unchanged, unchanged[:status])
        assert_equal(1, unchanged[:pkgrel])
        assert_equal(sha_initial, git_out(bare, "rev-parse", "refs/heads/master"))

        # 5. Recipe edit at same pkgver bumps pkgrel to 2 and does not re-bump on repeat
        edited_repo = File.join(dir, "edited-repo")
        edited_pkg_dir = File.join(edited_repo, "packaging", "aur", "runewarp-git")
        FileUtils.mkdir_p(edited_pkg_dir)
        edited_pkgbuild = static_pkgbuild.sub("options=('!lto')", "options=('!lto' '!debug')")
        edited_srcinfo = static_srcinfo.sub("\toptions = !lto\n", "\toptions = !lto\n\toptions = !debug\n")
        File.write(File.join(edited_pkg_dir, "PKGBUILD"), edited_pkgbuild, encoding: "utf-8")
        File.write(File.join(edited_pkg_dir, ".SRCINFO"), edited_srcinfo, encoding: "utf-8")

        bumped = Runewarp::Aur.publish!(
          package: "runewarp-git",
          remote_url: bare,
          skip_if_absent: true,
          repo_root: edited_repo,
          rpc_fetcher: owned_rpc
        )
        assert_equal(:updated, bumped[:status])
        assert_equal(2, bumped[:pkgrel])
        sha_bumped = git_out(bare, "rev-parse", "refs/heads/master")
        refute_equal(sha_initial, sha_bumped)
        assert_includes(git_out(bare, "show", "master:PKGBUILD"), "pkgrel=2\n")
        assert_includes(git_out(bare, "show", "master:.SRCINFO"), "\tpkgrel = 2\n")

        # Repeating publish with the same edited repo (still pkgrel=1 in source) must be unchanged at pkgrel=2
        still_unchanged = Runewarp::Aur.publish!(
          package: "runewarp-git",
          remote_url: bare,
          skip_if_absent: true,
          repo_root: edited_repo,
          rpc_fetcher: owned_rpc
        )
        assert_equal(:unchanged, still_unchanged[:status])
        assert_equal(2, still_unchanged[:pkgrel])
        assert_equal(sha_bumped, git_out(bare, "rev-parse", "refs/heads/master"))

        # 6. Lower static pkgver is refused
        downgrade_repo = File.join(dir, "downgrade-repo")
        downgrade_pkg_dir = File.join(downgrade_repo, "packaging", "aur", "runewarp-git")
        FileUtils.mkdir_p(downgrade_pkg_dir)
        downgrade_pkgbuild = static_pkgbuild.sub("pkgver=0.3.0.r0.g0000000", "pkgver=0.2.0.r0.g0000000")
        downgrade_srcinfo = static_srcinfo.sub("\tpkgver = 0.3.0.r0.g0000000\n", "\tpkgver = 0.2.0.r0.g0000000\n")
        File.write(File.join(downgrade_pkg_dir, "PKGBUILD"), downgrade_pkgbuild, encoding: "utf-8")
        File.write(File.join(downgrade_pkg_dir, ".SRCINFO"), downgrade_srcinfo, encoding: "utf-8")

        err = assert_raises(Runewarp::Error) do
          Runewarp::Aur.publish!(
            package: "runewarp-git",
            remote_url: bare,
            skip_if_absent: true,
            repo_root: downgrade_repo,
            rpc_fetcher: owned_rpc
          )
        end
        assert_includes(err.message, "downgrade")
        assert_equal(sha_bumped, git_out(bare, "rev-parse", "refs/heads/master"))
      end
    end
  end

  def test_publish_entrypoint_supports_runewarp_git_skip_if_absent
    with_fake_makepkg do
      Dir.mktmpdir("aur-git-cli") do |dir|
        bare = create_bare_aur_repo(dir, name: "runewarp-git")
        absent_rpc_body = JSON.generate("version" => 5, "type" => "multiinfo", "resultcount" => 0, "results" => [])

        with_http_rpc_server(absent_rpc_body) do |rpc_url|
          skipped = run_command(
            ruby_script("scripts", "publish-aur-package"),
            "--package", "runewarp-git",
            "--remote-url", bare,
            "--rpc-url", rpc_url,
            "--skip-if-absent"
          )
          assert(skipped.success?, skipped.stderr)
          assert_includes(skipped.stderr, "skipped:")
          assert_includes(skipped.stderr, "runewarp-git")
          refute(run_command("git", "-C", bare, "rev-parse", "--verify", "refs/heads/master").success?)
        end
      end
    end
  end
end
