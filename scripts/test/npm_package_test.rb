# frozen_string_literal: true

require_relative "support/test_helper"
require_relative "../lib/runewarp"

class NpmPackageTest < Minitest::Test
  Archives = Runewarp::ReleaseArchives
  TARGETS = %w[aarch64-apple-darwin aarch64-unknown-linux-musl x86_64-unknown-linux-musl].freeze

  def setup
    @root = Dir.mktmpdir
    @bundle = "#{@root}/bundle"
    @out = "#{@root}/output path"
    Dir.mkdir(@bundle)
    @version = Runewarp::Core.runewarp_version(REPO_ROOT)
    @contract = Runewarp::ReleaseContract.for_source(REPO_ROOT)
    @mtime = Archives.commit_time(REPO_ROOT)
    Archives.asset_names(@version).each { |name| File.write("#{@bundle}/#{name}", "unused") }
    @binaries = TARGETS.zip(["\xcf\xfa\xed\xfe\x0c\x00\x00\x01".b + [0, 2].pack("V2"), "AArch64", "Advanced Micro Devices X86-64"]).to_h
    @binaries.each { |target, bytes| archive(target, bytes) }
    File.write("#{@root}/readelf", %q{#!/bin/sh
for path do :; done
if [ "$(wc -c < "$path")" -gt 100 ]; then
  case "$(uname -m)" in x86_64) echo "Machine: Advanced Micro Devices X86-64";; *) echo "Machine: AArch64";; esac
else
  echo "Machine: $(cat "$path")"
fi
})
    File.chmod(0o755, "#{@root}/readelf")
  end

  def teardown
    FileUtils.rm_rf(@root)
  end

  def archive(target, bytes)
    docs = Archives.release_docs(REPO_ROOT, @contract)
    units = Archives.archive_units(@contract, target)
    path = "#{@bundle}/#{Archives.archive_name(@version, target)}"
    File.binwrite(path, Archives.archive_bytes(@version, target, bytes, docs, @mtime, units))
    path
  end

  def pack
    File.write("#{@bundle}/#{Archives.manifest_name(@version)}", Archives.manifest(@bundle, @version))
    yield if block_given?
    run_command("./scripts/release-archives", "pack-npm", "--dir", @bundle, "--out", @out,
                env: { "PATH" => "#{@root}:#{ENV.fetch('PATH')}" })
  end

  def test_smoke_rejects_changed_bytes_before_install
    result = run_command("./scripts/release-archives", "smoke-npm", "--dir", @root,
                         "--version", @version, "--commit", "a" * 40, "--sha256", "0" * 64)
    assert_includes result.stderr, "missing npm candidate"
    File.write("#{@root}/runewarp-#{@version}.tgz", "changed")
    result = run_command("./scripts/release-archives", "smoke-npm", "--dir", @root,
                         "--version", @version, "--commit", "a" * 40, "--sha256", "0" * 64)
    refute result.success?
    assert_includes result.stderr, "npm digest mismatch"
    refute_includes result.stderr, "Installing"
  end

  def test_rejects_swapped_linux_payloads_even_with_matching_checksums
    archive(TARGETS.last, "AArch64")
    result = pack
    refute result.success?
    assert_includes result.stderr, "ELF machine"
    refute File.exist?(@out)
  end

  def test_rejects_link_to_archive
    path = archive(TARGETS.first, "ignored")
    File.rename(path, "#{@root}/outside")
    File.symlink("#{@root}/outside", path)
    assert_includes pack.stderr, "must be a regular file"
  end

  def test_rejects_corrupt_gzip
    File.write(archive(TARGETS.first, "ignored"), "broken")
    assert_includes pack.stderr, "invalid release archive"
  end

  def test_rejects_extra_files
    File.write("#{@bundle}/.npmrc", "unexpected")
    assert_includes pack.stderr, "unexpected or missing"
  end

  def test_rejects_wrong_apple_signature
    archive(TARGETS.first, "x86_64")
    assert_includes pack.stderr, "arm64 Mach-O"
  end

  def test_rejects_dynamic_linux_binary
    archive(TARGETS[1], "AArch64\n(NEEDED) Shared library: [libc.so.6]")
    assert_includes pack.stderr, "expected a static binary"
  end

  def test_rejects_traversal_before_extraction
    path = archive(TARGETS.first, "ignored")
    tar = Zlib::GzipReader.open(path, &:read).b
    tar.sub!("/runewarp\0", "/../other\0")
    File.binwrite(path, Archives.gzip(tar, @mtime))
    assert_includes pack.stderr, "has no"
  end

  def test_rejects_missing_archive
    result = pack { File.unlink("#{@bundle}/#{Archives.archive_name(@version, TARGETS.first)}") }
    assert_includes result.stderr, "unexpected or missing"
  end

  def test_rejects_changed_archive
    result = pack { archive(TARGETS.first, "changed") }
    assert_includes result.stderr, "does not match manifest"
  end

  def test_rejects_wrong_mode
    path = archive(TARGETS.first, "ignored")
    tar = Zlib::GzipReader.open(path, &:read).b
    tar[tar.index("/runewarp\0") - Archives.archive_root(@version, TARGETS.first).size + 100, 7] = "0000644"
    File.binwrite(path, Archives.gzip(tar, @mtime))
    assert_includes pack.stderr, "expected 0755"
  end
end
