# frozen_string_literal: true

module Runewarp
  module ReleaseDocs
    FIRST_NIX_FLAKE_VERSION = Gem::Version.new("0.3.0")
    FIRST_PACKAGE_MANAGER_VERSION = Gem::Version.new("0.3.0")
    FIRST_NPM_VERSION = Gem::Version.new("0.4.0")

    module_function

    def validate_metadata!(mode:, repo_root:, tag_repo_root: nil, release_tag: nil)
      tag_repo_root ||= repo_root

      changelog_path = File.join(repo_root, "CHANGELOG.md")
      cargo_toml_path = File.join(repo_root, "Cargo.toml")

      Core.die("Cargo.toml is required at #{cargo_toml_path}") unless File.file?(cargo_toml_path)
      Core.die("CHANGELOG.md is required at #{changelog_path}") unless File.file?(changelog_path)

      first_line = File.open(changelog_path, "r", encoding: "utf-8", &:readline).chomp
      Core.die("CHANGELOG.md must start with a '# Changelog' heading") unless first_line == "# Changelog"

      cargo_version = Core.runewarp_version(repo_root)
      Core.die("failed to read version from Cargo.toml") if cargo_version.nil? || cargo_version.empty?

      validate_ci_mode!(cargo_version, changelog_path)
      validate_release_mode!(repo_root, tag_repo_root, cargo_version, release_tag) if mode == "release"

      Core.success("release metadata is valid")
    end

    def validate_ci_mode!(cargo_version, changelog_path)
      first_heading = Changelog.first_h2_heading(changelog_path)
      Core.die("CHANGELOG.md must contain at least one level-2 section heading") if first_heading.nil? || first_heading.empty?

      normalized_first_heading = Changelog.normalize_heading(first_heading)
      Changelog.validate_release_headings!(changelog_path)
      Changelog.validate_subsection_headings!(changelog_path)

      if ReleaseMetadata.stable_version?(cargo_version)
        release_heading = Changelog.find_release_heading(changelog_path, cargo_version)
        Core.die("stable Cargo version #{cargo_version} requires a matching changelog release entry") if release_heading.nil? || release_heading.empty?
        Core.die("stable Cargo version #{cargo_version} must not keep an Unreleased section") if Changelog.unreleased_heading?(changelog_path)
        Core.die("stable Cargo version #{cargo_version} requires the top changelog section to match that release") unless first_heading.start_with?("[#{cargo_version}]")
        Core.die("release entry #{cargo_version} must contain at least one bullet item") unless Changelog.section_has_list_item?(changelog_path, release_heading)
        return
      end

      Core.die("pre-release Cargo version #{cargo_version} requires Unreleased to be the top changelog section") unless normalized_first_heading == "Unreleased"
      Core.die("pre-release Cargo version #{cargo_version} requires an Unreleased section") unless Changelog.unreleased_heading?(changelog_path)
    end

    def validate_release_mode!(repo_root, tag_repo_root, cargo_version, release_tag)
      Core.die("release mode requires --tag vX.Y.Z") if release_tag.nil? || release_tag.empty?
      Core.die("release mode requires a stable Cargo version, found #{cargo_version}") unless ReleaseMetadata.stable_version?(cargo_version)

      expected_tag = ReleaseMetadata.tag_from_version(cargo_version)
      Core.die("release tag #{release_tag} must match Cargo version #{cargo_version} as #{expected_tag}") unless release_tag == expected_tag

      tag_commit = Shell.capture!("git", "-C", tag_repo_root, "rev-list", "-n1", release_tag, allow_failure: true).strip
      Core.die("git tag #{release_tag} does not exist in #{tag_repo_root}") if tag_commit.empty?

      head_commit = Shell.capture!("git", "-C", repo_root, "rev-parse", "HEAD").strip
      Core.die("git tag #{release_tag} must point at HEAD") unless tag_commit == head_commit

      render_release_notes(repo_root: repo_root, version: cargo_version)
    end

    # Renders the release body. with_archives adds the archive downloads, manifest and
    # attestation check; pass it only for a release that carries those assets.
    def render_release_notes(repo_root:, version:, with_archives: false, crates_io_paused: CratesIo.publishing_paused?, image_digest: nil)
      changelog_path = File.join(repo_root, "CHANGELOG.md")
      Core.die("CHANGELOG.md is required at #{changelog_path}") unless File.file?(changelog_path)

      validated_digest = validate_image_digest(image_digest)

      release_heading = Changelog.find_release_heading(changelog_path, version)
      Core.die("CHANGELOG.md does not contain a release entry for #{version}") if release_heading.nil? || release_heading.empty?

      Changelog.validate_section_subsection_headings!(changelog_path, release_heading)
      release_body = Changelog.print_release_section(changelog_path, release_heading)

      install = +"#{release_body}\n\n## Install\n\n"
      install << archive_install_notes(version, image_digest: validated_digest) if with_archives
      install << "```bash\n#{install_commands(version, crates_io_paused: crates_io_paused, image_digest: validated_digest).join("\n")}\n```\n"
    end

    def validate_image_digest(image_digest)
      return nil if image_digest.nil? || image_digest.empty?

      digest = image_digest.strip
      Core.die("image digest #{digest.inspect} must be a sha256 digest") unless digest.match?(/\Asha256:[0-9a-f]{64}\z/)

      digest
    end

    def install_commands(version, crates_io_paused:, image_digest: nil)
      commands = []
      if package_managers_available?(version)
        commands << "brew install runewarp/tap/runewarp"
        commands << "yay -S runewarp-bin"
      end
      commands << "npm install -g runewarp" if npm_available?(version)
      commands << "nix run github:runewarp/runewarp/v#{version}" if nix_flake_available?(version)
      commands << "cargo install --version #{version} runewarp" unless crates_io_paused
      commands << "cargo install --git https://github.com/runewarp/runewarp --tag v#{version} --locked"
      commands << "docker pull runewarp/runewarp:#{version}"
      commands << "docker pull runewarp/runewarp@#{image_digest}" if image_digest
      commands
    end

    def package_managers_available?(version)
      Gem::Version.correct?(version) && Gem::Version.new(version) >= FIRST_PACKAGE_MANAGER_VERSION
    end

    def install_channel_names(version)
      names = []
      names.push("Homebrew", "the AUR") if package_managers_available?(version)
      names << "npm" if npm_available?(version)
      names << "Nix" if nix_flake_available?(version)
      names.push("Cargo", "Docker")
      names.length == 2 ? names.join(" or ") : "#{names[0..-2].join(', ')}, or #{names[-1]}"
    end

    def npm_available?(version)
      Gem::Version.correct?(version) && Gem::Version.new(version) >= FIRST_NPM_VERSION
    end

    def nix_flake_available?(version)
      Gem::Version.correct?(version) && Gem::Version.new(version) >= FIRST_NIX_FLAKE_VERSION
    end

    # What each libc kind asks of the host, as release notes describe it.
    def archive_requirement(target)
      case ReleaseArchives::TARGET_SPECS.fetch(target).fetch(:libc)
      when :macos then "macOS #{ReleaseArchives::MACOS_MINIMUM} or newer"
      when :glibc then glibc_requirement
      when :musl_static then "static musl for any distribution including Alpine"
      end
    end

    def glibc_requirement
      "glibc #{ReleaseArchives::GLIBC_FLOOR} or newer"
    end

    # Lists the archives of the release's own generation, each with its platform and libc.
    def archive_install_notes(version, image_digest: nil)
      linux = ReleaseArchives.archive_name(version, "x86_64-unknown-linux-gnu")
      deb_amd64 = ReleaseArchives.deb_name(version, "x86_64-unknown-linux-gnu")
      deb_arm64 = ReleaseArchives.deb_name(version, "aarch64-unknown-linux-gnu")
      rpm_x86_64 = ReleaseArchives.rpm_name(version, "x86_64-unknown-linux-gnu")
      rpm_aarch64 = ReleaseArchives.rpm_name(version, "aarch64-unknown-linux-gnu")
      manifest = ReleaseArchives.manifest_name(version)
      notes = +"Prebuilt archives:\n\n"
      ReleaseArchives.targets(version).each do |target|
        platform = ReleaseArchives::TARGET_SPECS.fetch(target).fetch(:platform)
        notes << "- #{platform}, #{archive_requirement(target)}: `#{ReleaseArchives.archive_name(version, target)}`\n"
      end
      notes << "- Debian/Ubuntu, #{glibc_requirement}: `#{deb_amd64}`, `#{deb_arm64}`\n"
      notes << "- Rocky/RHEL/Fedora, #{glibc_requirement}: `#{rpm_x86_64}`, `#{rpm_aarch64}`\n"
      notes << "- SHA-256 manifest: `#{manifest}`\n"
      notes << "- Image digest record: `#{ReleaseArchives.image_record_name(version)}`\n" if image_digest
      notes << "\n"
      notes << "Install a downloaded Linux package:\n\n"
      notes << "```bash\nsudo apt install ./#{deb_amd64}\nsudo dnf install ./#{rpm_x86_64}\n```\n\n"
      notes << "Check a download against the manifest and its build provenance:\n\n"
      notes << "```bash\nsha256sum --ignore-missing -c #{manifest}\ngh attestation verify #{linux} --repo runewarp/runewarp\n```\n\n"
      notes << "Or install with #{install_channel_names(version)}:\n\n"
    end
  end
end
