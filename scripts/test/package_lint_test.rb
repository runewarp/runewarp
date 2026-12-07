# frozen_string_literal: true

require_relative "support/test_helper"
require_relative "../lib/runewarp"

class PackageLintTest < Minitest::Test
  VERSION = "0.3.0"
  LINTIAN_OUTPUT = <<~OUT
    E: runewarp: copyright-file-contains-full-apache-2-license
    E: runewarp: copyright-not-using-common-license-for-apache2
    E: runewarp: description-starts-with-package-name
    E: runewarp: extended-description-is-empty
    E: runewarp: no-changelog usr/share/doc/runewarp/changelog.gz (native package)
    E: runewarp: unstripped-binary-or-object [usr/bin/runewarp]
    W: runewarp: no-manual-page [usr/bin/runewarp]
    W: runewarp: synopsis-too-long
    W: runewarp: unknown-field License
  OUT
  RPMLINT_OUTPUT = <<~OUT
    ============================ rpmlint session starts ============================
    rpmlint: 2.7.0
    runewarp.x86_64: W: unstripped-binary-or-object /usr/bin/runewarp
    runewarp.x86_64: E: summary-too-long Runewarp is an ingress tunneling platform.
    runewarp.x86_64: W: summary-ended-with-dot Runewarp is an ingress tunneling platform.
    runewarp.x86_64: E: no-signature
    runewarp.x86_64: W: no-manual-page-for-binary runewarp
    runewarp.x86_64: E: no-changelogname-tag
    runewarp.x86_64: W: name-repeated-in-summary Runewarp
    runewarp.x86_64: W: invalid-license Apache-2.0
    runewarp.x86_64: E: explicit-lib-dependency libgcc
    runewarp.x86_64: E: description-line-too-long Runewarp is an ingress tunneling platform.
     1 packages and 0 specfiles checked; 5 errors, 5 warnings, 0 filtered, 5 badness; has taken 0.5 s
  OUT

  def setup
    @temp_dir = Dir.mktmpdir("package-lint-test")
    @bin_dir = File.join(@temp_dir, "bin")
    @dist = File.join(@temp_dir, "dist")
    FileUtils.mkdir_p([@bin_dir, @dist])
    %W[runewarp_#{VERSION}_amd64.deb runewarp_#{VERSION}_arm64.deb runewarp-#{VERSION}-1.x86_64.rpm runewarp-#{VERSION}-1.aarch64.rpm].each do |name|
      File.write(File.join(@dist, name), name)
    end
    write_tool("lintian", "LINTIAN", 2)
    write_tool("rpmlint", "RPMLINT", 64)
  end

  def teardown
    FileUtils.rm_rf(@temp_dir)
  end

  def write_tool(name, env, status)
    path = File.join(@bin_dir, name)
    File.write(path, <<~RUBY)
      #!/usr/bin/env ruby
      File.open(ENV.fetch("FAKE_LINT_LOG"), "a") { |log| log.puts("#{name} " + ARGV.join(" ")) }
      print ENV.fetch("FAKE_#{env}_OUTPUT")
      exit Integer(ENV.fetch("FAKE_#{env}_STATUS", "#{status}"))
    RUBY
    File.chmod(0o755, path)
  end

  def lint(lintian: LINTIAN_OUTPUT, rpmlint: RPMLINT_OUTPUT, env: {})
    run_command(
      ruby_script("scripts", "release-archives"), "lint-packages", "--dir", @dist, "--version", VERSION,
      env: {
        "PATH" => "#{@bin_dir}:#{ENV.fetch('PATH')}", "FAKE_LINT_LOG" => File.join(@temp_dir, "lint.log"),
        "FAKE_LINTIAN_OUTPUT" => lintian, "FAKE_RPMLINT_OUTPUT" => rpmlint
      }.merge(env)
    )
  end

  def test_accepts_the_recorded_tags_on_every_package
    result = lint

    assert(result.success?, result.stderr)
    calls = File.readlines(File.join(@temp_dir, "lint.log"), chomp: true)
    assert_equal(4, calls.length)
    assert(calls.any? { |call| call.start_with?("lintian ") && call.end_with?("runewarp_#{VERSION}_arm64.deb") })
    assert(calls.any? { |call| call.start_with?("rpmlint ") && call.end_with?("runewarp-#{VERSION}-1.x86_64.rpm") })
    assert_match(/runewarp-#{VERSION}-1.x86_64.rpm: rpmlint accepted: .*unstripped-binary-or-object/, result.stderr)
  end

  def test_fails_on_a_lintian_tag_that_is_not_accepted
    result = lint(lintian: "#{LINTIAN_OUTPUT}E: runewarp: systemd-service-file-refers-to-unusual-wantedby-target\n")

    refute(result.success?)
    assert_includes(result.stderr, "runewarp_#{VERSION}_arm64.deb: lintian reported systemd-service-file-refers-to-unusual-wantedby-target")
  end

  def test_fails_on_an_rpmlint_warning_that_is_not_accepted
    result = lint(rpmlint: RPMLINT_OUTPUT.sub("rpmlint: 2.7.0\n", "rpmlint: 2.7.0\nrunewarp.x86_64: W: systemd-unit-in-etc /etc/systemd/system/x.service\n"))

    refute(result.success?)
    assert_includes(result.stderr, "rpmlint reported systemd-unit-in-etc")
  end

  def test_fails_when_a_linter_cannot_read_a_package
    result = lint(rpmlint: "(none): E: fatal error while reading package\n", env: { "FAKE_RPMLINT_STATUS" => "3" })

    refute(result.success?)
    assert_includes(result.stderr, "rpmlint could not check")
  end
  # Lintian exits 1 only for a runtime failure, so its partial output proves nothing.
  def test_fails_when_lintian_errors_after_printing_accepted_tags
    result = lint(env: { "FAKE_LINTIAN_STATUS" => "1" })

    refute(result.success?)
    assert_includes(result.stderr, "runewarp_#{VERSION}_arm64.deb: lintian could not check it (exit 1)")
  end

  def test_fails_when_rpmlint_exits_with_an_unknown_status
    result = lint(env: { "FAKE_RPMLINT_STATUS" => "1" })

    refute(result.success?)
    assert_includes(result.stderr, "rpmlint could not check it (exit 1)")
  end

  # Lintian 2.129 also exits 2, with no tags, when it cannot read the package.
  def test_fails_when_lintian_cannot_read_a_package
    result = lint(lintian: "runewarp_#{VERSION}_arm64.deb is not a readable file\n")

    refute(result.success?)
    assert_includes(result.stderr, "lintian could not check it (exit 2)")
  end
end
