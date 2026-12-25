# frozen_string_literal: true

require_relative "support/test_helper"
require_relative "../lib/runewarp"

class ReleaseDocsTest < Minitest::Test
  def write_repo_files(repo_root, version:, changelog:)
    File.write(File.join(repo_root, "Cargo.toml"), <<~TOML, encoding: "utf-8")
      [package]
      name = "runewarp"
      version = "#{version}"
      edition = "2024"
    TOML
    File.write(File.join(repo_root, "CHANGELOG.md"), changelog, encoding: "utf-8")
  end

  def init_git_repo(repo_root, tag)
    system("git", "-C", repo_root, "init", "-q", exception: true)
    system("git", "-C", repo_root, "config", "user.name", "Runewarp Tests", exception: true)
    system("git", "-C", repo_root, "config", "user.email", "tests@example.com", exception: true)
    system("git", "-C", repo_root, "config", "commit.gpgsign", "false", exception: true)
    system("git", "-C", repo_root, "add", "Cargo.toml", "CHANGELOG.md", exception: true)
    system("git", "-C", repo_root, "commit", "-qm", "test release metadata", exception: true)
    system("git", "-C", repo_root, "tag", "-a", tag, "-m", tag, exception: true)
  end

  def test_ci_mode_accepts_a_stable_release_entry_without_unreleased
    Dir.mktmpdir do |repo_root|
      write_repo_files(repo_root, version: "0.1.0", changelog: stable_changelog)
      result = run_command(ruby_script("scripts", "validate-release-metadata"), "ci", "--repo-root", repo_root)
      assert(result.success?, result.stderr)
    end
  end

  def test_ci_mode_rejects_unreleased_for_a_stable_version
    Dir.mktmpdir do |repo_root|
      write_repo_files(repo_root, version: "0.1.0", changelog: stable_with_unreleased_changelog)
      result = run_command(ruby_script("scripts", "validate-release-metadata"), "ci", "--repo-root", repo_root)
      refute(result.success?)
      assert_includes(result.stderr, "must not keep an Unreleased section")
    end
  end

  def test_ci_mode_accepts_a_dev_version_with_unreleased
    Dir.mktmpdir do |repo_root|
      write_repo_files(repo_root, version: "0.2.0-dev", changelog: unreleased_changelog)
      result = run_command(ruby_script("scripts", "validate-release-metadata"), "ci", "--repo-root", repo_root)
      assert(result.success?, result.stderr)
    end
  end

  def test_ci_mode_rejects_nonstandard_changelog_subsections
    Dir.mktmpdir do |repo_root|
      write_repo_files(repo_root, version: "0.1.0", changelog: invalid_subsection_changelog)
      result = run_command(ruby_script("scripts", "validate-release-metadata"), "ci", "--repo-root", repo_root)
      refute(result.success?)
      assert_includes(result.stderr, "invalid changelog subsection: Features")
    end
  end

  def test_release_mode_requires_a_matching_head_tag
    Dir.mktmpdir do |repo_root|
      write_repo_files(repo_root, version: "0.1.0", changelog: stable_changelog)
      init_git_repo(repo_root, "v0.1.0")
      result = run_command(ruby_script("scripts", "validate-release-metadata"), "release", "--repo-root", repo_root, "--tag", "v0.1.0")
      assert(result.success?, result.stderr)
    end
  end

  def test_release_mode_rejects_a_mismatched_tag
    Dir.mktmpdir do |repo_root|
      write_repo_files(repo_root, version: "0.1.0", changelog: stable_changelog)
      init_git_repo(repo_root, "v0.1.0")
      result = run_command(ruby_script("scripts", "validate-release-metadata"), "release", "--repo-root", repo_root, "--tag", "v0.1.1")
      refute(result.success?)
      assert_includes(result.stderr, "must match Cargo version 0.1.0")
    end
  end

  def test_render_release_notes_outputs_the_changelog_entry_and_install_appendix
    Dir.mktmpdir do |repo_root|
      write_repo_files(repo_root, version: "0.3.0", changelog: release_notes_changelog_for("0.3.0"))
      result = run_command(ruby_script("scripts", "render-release-notes"), "--repo-root", repo_root, "--version", "0.3.0")
      assert(result.success?, result.stderr)
      assert_includes(result.stdout, "\n## Added\n")
      refute_includes(result.stdout, "\n### Added\n")
      assert_includes(result.stdout, "- Public release metadata contract.")
      assert_includes(result.stdout, "\n## Security\n")
      assert_includes(result.stdout, "## Install")
      assert_includes(result.stdout, "nix run github:runewarp/runewarp/v0.3.0")
      assert_includes(result.stdout, "brew install runewarp/tap/runewarp")
      assert_includes(result.stdout, "yay -S runewarp-bin")
      assert_includes(result.stdout, "cargo install --git https://github.com/runewarp/runewarp --tag v0.3.0 --locked")
      assert_includes(result.stdout, "docker pull runewarp/runewarp:0.3.0")
      if Runewarp::CratesIo.publishing_paused?
        refute_includes(result.stdout, "cargo install --version 0.3.0 runewarp")
      else
        assert_includes(result.stdout, "cargo install --version 0.3.0 runewarp")
      end
    end
  end

  def test_render_release_notes_omits_nix_for_pre_flake_releases
    Dir.mktmpdir do |repo_root|
      write_repo_files(repo_root, version: "0.2.0", changelog: release_notes_changelog_for("0.2.0"))
      result = run_command(ruby_script("scripts", "render-release-notes"), "--repo-root", repo_root, "--version", "0.2.0")
      assert(result.success?, result.stderr)
      refute_includes(result.stdout, "nix run")
      refute_includes(result.stdout, "brew install")
      refute_includes(result.stdout, "yay -S")
      assert_includes(result.stdout, "cargo install --git https://github.com/runewarp/runewarp --tag v0.2.0 --locked")
      assert_includes(result.stdout, "docker pull runewarp/runewarp:0.2.0")
    end
  end

  def test_render_release_notes_omits_crates_io_install_while_paused_and_includes_it_when_enabled
    Dir.mktmpdir do |repo_root|
      write_repo_files(repo_root, version: "0.3.0", changelog: release_notes_changelog_for("0.3.0"))

      paused_notes = Runewarp::ReleaseDocs.render_release_notes(
        repo_root: repo_root,
        version: "0.3.0",
        crates_io_paused: true
      )
      refute_includes(paused_notes, "cargo install --version 0.3.0 runewarp")
      assert_includes(paused_notes, "nix run github:runewarp/runewarp/v0.3.0")
      assert_includes(paused_notes, "cargo install --git https://github.com/runewarp/runewarp --tag v0.3.0 --locked")
      assert_includes(paused_notes, "docker pull runewarp/runewarp:0.3.0")

      enabled_notes = Runewarp::ReleaseDocs.render_release_notes(
        repo_root: repo_root,
        version: "0.3.0",
        crates_io_paused: false
      )
      assert_includes(enabled_notes, "cargo install --version 0.3.0 runewarp")
      assert_includes(enabled_notes, "nix run github:runewarp/runewarp/v0.3.0")
      assert_includes(enabled_notes, "cargo install --git https://github.com/runewarp/runewarp --tag v0.3.0 --locked")
      assert_includes(enabled_notes, "docker pull runewarp/runewarp:0.3.0")
    end
  end

  def test_render_release_notes_leaves_archives_out_unless_the_release_carries_them
    Dir.mktmpdir do |repo_root|
      write_repo_files(repo_root, version: "0.1.0", changelog: release_notes_changelog)
      result = run_command(ruby_script("scripts", "render-release-notes"), "--repo-root", repo_root, "--version", "0.1.0")
      assert(result.success?, result.stderr)
      refute_includes(result.stdout, ".tar.gz")
      refute_includes(result.stdout, ".deb")
      refute_includes(result.stdout, ".rpm")
      refute_includes(result.stdout, "sha256sums")
      refute_includes(result.stdout, "gh attestation verify")
    end
  end

  def test_render_release_notes_lists_archives_packages_manifest_and_attestation_check_when_carried
    Dir.mktmpdir do |repo_root|
      write_repo_files(repo_root, version: "0.3.0", changelog: release_notes_changelog_for("0.3.0"))
      result = run_command(ruby_script("scripts", "render-release-notes"), "--repo-root", repo_root, "--version", "0.3.0", "--with-archives")
      assert(result.success?, result.stderr)
      %w[aarch64-apple-darwin x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu].each do |target|
        assert_includes(result.stdout, "runewarp-0.3.0-#{target}.tar.gz")
      end
      assert_includes(result.stdout, "runewarp_0.3.0_amd64.deb")
      assert_includes(result.stdout, "runewarp_0.3.0_arm64.deb")
      assert_includes(result.stdout, "runewarp-0.3.0-1.x86_64.rpm")
      assert_includes(result.stdout, "runewarp-0.3.0-1.aarch64.rpm")
      assert_includes(result.stdout, "sudo apt install ./runewarp_0.3.0_amd64.deb")
      assert_includes(result.stdout, "sudo dnf install ./runewarp-0.3.0-1.x86_64.rpm")
      assert_includes(result.stdout, "runewarp-0.3.0-sha256sums.txt")
      assert_includes(result.stdout, "sha256sum --ignore-missing -c runewarp-0.3.0-sha256sums.txt")
      assert_includes(result.stdout, "gh attestation verify runewarp-0.3.0-x86_64-unknown-linux-gnu.tar.gz --repo runewarp/runewarp")
      assert_includes(result.stdout, "glibc 2.31")
      assert_includes(result.stdout, "Or install with Homebrew, the AUR, Nix, Cargo, or Docker:")
      refute_includes(result.stdout, "npm install")
      assert_includes(result.stdout, "nix run github:runewarp/runewarp/v0.3.0")
      assert_includes(result.stdout, "cargo install --git https://github.com/runewarp/runewarp --tag v0.3.0 --locked")
      assert_includes(result.stdout, "docker pull runewarp/runewarp:0.3.0")
    end
  end

  def test_render_release_notes_list_each_generations_archives_with_platform_and_libc
    {
      "0.3.0" => <<~MD,
        Prebuilt archives:

        - macOS (Apple silicon), macOS 11.0 or newer: `runewarp-0.3.0-aarch64-apple-darwin.tar.gz`
        - Linux ARM64, glibc 2.31 or newer: `runewarp-0.3.0-aarch64-unknown-linux-gnu.tar.gz`
        - Linux x86-64, glibc 2.31 or newer: `runewarp-0.3.0-x86_64-unknown-linux-gnu.tar.gz`
        - Debian/Ubuntu, glibc 2.31 or newer: `runewarp_0.3.0_amd64.deb`, `runewarp_0.3.0_arm64.deb`
        - Rocky/RHEL/Fedora, glibc 2.31 or newer: `runewarp-0.3.0-1.x86_64.rpm`, `runewarp-0.3.0-1.aarch64.rpm`
        - SHA-256 manifest: `runewarp-0.3.0-sha256sums.txt`
      MD
      "0.4.0" => <<~MD
        Prebuilt archives:

        - macOS (Apple silicon), macOS 11.0 or newer: `runewarp-0.4.0-aarch64-apple-darwin.tar.gz`
        - Linux ARM64, glibc 2.31 or newer: `runewarp-0.4.0-aarch64-unknown-linux-gnu.tar.gz`
        - Linux ARM64, static musl for any distribution including Alpine: `runewarp-0.4.0-aarch64-unknown-linux-musl.tar.gz`
        - Linux ARMv7 (Raspberry Pi 2 and later, 32-bit), glibc 2.31 or newer: `runewarp-0.4.0-armv7-unknown-linux-gnueabihf.tar.gz`
        - Linux x86-64, glibc 2.31 or newer: `runewarp-0.4.0-x86_64-unknown-linux-gnu.tar.gz`
        - Linux x86-64, static musl for any distribution including Alpine: `runewarp-0.4.0-x86_64-unknown-linux-musl.tar.gz`
        - Debian/Ubuntu, glibc 2.31 or newer: `runewarp_0.4.0_amd64.deb`, `runewarp_0.4.0_arm64.deb`
        - Rocky/RHEL/Fedora, glibc 2.31 or newer: `runewarp-0.4.0-1.x86_64.rpm`, `runewarp-0.4.0-1.aarch64.rpm`
        - SHA-256 manifest: `runewarp-0.4.0-sha256sums.txt`
      MD
    }.each do |version, expected|
      Dir.mktmpdir do |repo_root|
        write_repo_files(repo_root, version: version, changelog: release_notes_changelog_for(version))
        result = run_command(ruby_script("scripts", "render-release-notes"), "--repo-root", repo_root, "--version", version, "--with-archives")
        assert(result.success?, result.stderr)
        assert_includes(result.stdout, "## Install\n\n#{expected}\n", version)
      end
    end
  end

  def test_render_release_notes_includes_npm_from_0_4_0_and_omits_it_for_0_3_0
    Dir.mktmpdir do |repo_root|
      write_repo_files(repo_root, version: "0.4.0", changelog: release_notes_changelog_for("0.4.0"))
      result = run_command(ruby_script("scripts", "render-release-notes"), "--repo-root", repo_root, "--version", "0.4.0", "--with-archives")
      assert(result.success?, result.stderr)
      assert_includes(result.stdout, "Or install with Homebrew, the AUR, npm, Nix, Cargo, or Docker:")
      assert_includes(result.stdout, "npm install -g runewarp")
    end

    Dir.mktmpdir do |repo_root|
      write_repo_files(repo_root, version: "0.3.0", changelog: release_notes_changelog_for("0.3.0"))
      result = run_command(ruby_script("scripts", "render-release-notes"), "--repo-root", repo_root, "--version", "0.3.0", "--with-archives")
      assert(result.success?, result.stderr)
      assert_includes(result.stdout, "Or install with Homebrew, the AUR, Nix, Cargo, or Docker:")
      refute_includes(result.stdout, "npm install")
    end
  end

  def test_render_release_notes_includes_candidate_image_digest_line_when_provided
    Dir.mktmpdir do |repo_root|
      digest = "sha256:#{'a' * 64}"
      write_repo_files(repo_root, version: "0.3.0", changelog: release_notes_changelog_for("0.3.0"))
      result = run_command(ruby_script("scripts", "render-release-notes"), "--repo-root", repo_root, "--version", "0.3.0", "--with-archives", "--image-digest", digest)
      assert(result.success?, result.stderr)
      assert_includes(result.stdout, "runewarp-0.3.0-image.txt")
      assert_includes(result.stdout, "docker pull runewarp/runewarp:0.3.0\ndocker pull runewarp/runewarp@#{digest}\n")
    end
  end

  def test_render_release_notes_rejects_malformed_image_digest
    Dir.mktmpdir do |repo_root|
      write_repo_files(repo_root, version: "0.3.0", changelog: release_notes_changelog_for("0.3.0"))
      result = run_command(ruby_script("scripts", "render-release-notes"), "--repo-root", repo_root, "--version", "0.3.0", "--image-digest", "not-a-digest")
      refute(result.success?)
      assert_includes(result.stderr, "sha256 digest")
    end
  end

  def test_render_release_notes_rejects_a_near_match_heading
    Dir.mktmpdir do |repo_root|
      write_repo_files(repo_root, version: "0.1.0", changelog: near_match_changelog)
      result = run_command(ruby_script("scripts", "render-release-notes"), "--repo-root", repo_root, "--version", "0.1.0")
      refute(result.success?)
      assert_includes(result.stderr, "does not contain a release entry for 0.1.0")
    end
  end

  def test_render_release_notes_rejects_invalid_subsections_in_the_requested_release
    Dir.mktmpdir do |repo_root|
      write_repo_files(repo_root, version: "0.1.0", changelog: invalid_subsection_changelog)
      result = run_command(ruby_script("scripts", "render-release-notes"), "--repo-root", repo_root, "--version", "0.1.0")
      refute(result.success?)
      assert_includes(result.stderr, "invalid changelog subsection: Features")
    end
  end

  def test_render_release_notes_only_validates_the_requested_release_section
    Dir.mktmpdir do |repo_root|
      write_repo_files(repo_root, version: "0.1.0", changelog: future_invalid_subsection_changelog)
      result = run_command(ruby_script("scripts", "render-release-notes"), "--repo-root", repo_root, "--version", "0.1.0")
      assert(result.success?, result.stderr)
      assert_includes(result.stdout, "- Public release metadata contract.")
      refute_includes(result.stdout, "Future invalid subsection.")
    end
  end

  private

  def changelog_prelude
    "# Changelog\n\nAll notable changes to Runewarp will be documented in this file.\n\nThe format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).\n\n"
  end

  def stable_changelog
    "#{changelog_prelude}## [0.1.0] - 2026-05-29\n\n### Added\n\n- Public release metadata contract.\n"
  end

  def stable_with_unreleased_changelog
    "#{changelog_prelude}## [Unreleased]\n\n### Added\n\n- Work in progress.\n\n## [0.1.0] - 2026-05-29\n\n### Added\n\n- Public release metadata contract.\n"
  end

  def unreleased_changelog
    "#{changelog_prelude}## [Unreleased]\n\n### Added\n\n- Upcoming release notes.\n\n## [0.1.0] - 2026-05-29\n\n### Added\n\n- Public release metadata contract.\n"
  end

  def invalid_subsection_changelog
    "#{changelog_prelude}## [0.1.0] - 2026-05-29\n\n### Features\n\n- Public release metadata contract.\n"
  end

  def release_notes_changelog
    release_notes_changelog_for("0.1.0")
  end

  def release_notes_changelog_for(version)
    "#{changelog_prelude}## [#{version}] - 2026-05-29\n\n### Added\n\n- Public release metadata contract.\n\n### Security\n\n- Stable trust boundaries.\n"
  end

  def near_match_changelog
    "#{changelog_prelude}## [0x1x0] - 2026-05-29\n\n### Added\n\n- Wrong release heading.\n"
  end

  def future_invalid_subsection_changelog
    "#{changelog_prelude}## [0.2.0] - 2026-05-30\n\n### Features\n\n- Future invalid subsection.\n\n## [0.1.0] - 2026-05-29\n\n### Added\n\n- Public release metadata contract.\n"
  end
end
