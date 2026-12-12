# frozen_string_literal: true

module Runewarp
  # Runs lintian on each .deb and rpmlint on each .rpm and fails on any tag outside the
  # accepted lists below. Every accepted tag is a deliberate property of the nFPM packages,
  # recorded with its reason in docs/release-automation.md; a new tag, such as one about the
  # systemd units, fails until it is fixed or accepted there too.
  module PackageLint
    module_function

    ACCEPTED_LINTIAN_TAGS = {
      "copyright-file-contains-full-apache-2-license" => "the copyright file holds both project license texts",
      "copyright-not-using-common-license-for-apache2" => "the copyright file holds both project license texts",
      "description-starts-with-package-name" => "the description is the Cargo.toml description",
      "extended-description-is-empty" => "the description is the Cargo.toml description",
      "synopsis-too-long" => "the description is the Cargo.toml description",
      "no-changelog" => "the package ships CHANGELOG.md, not a Debian changelog",
      "unstripped-binary-or-object" => "archives and packages ship the same release binary bytes",
      "no-manual-page" => "Runewarp ships --help, not manual pages",
      "unknown-field" => "the License control field is deliberate"
    }.freeze
    ACCEPTED_RPMLINT_TAGS = {
      "summary-too-long" => "the summary is the Cargo.toml description",
      "summary-ended-with-dot" => "the summary is the Cargo.toml description",
      "name-repeated-in-summary" => "the summary is the Cargo.toml description",
      "description-line-too-long" => "the description is the Cargo.toml description",
      "no-signature" => "packages are covered by the SHA-256 manifest and attestations, not GPG signatures",
      "no-changelogname-tag" => "the package ships CHANGELOG.md, not an RPM changelog",
      "unstripped-binary-or-object" => "archives and packages ship the same release binary bytes",
      "no-manual-page-for-binary" => "Runewarp ships --help, not manual pages",
      "invalid-license" => "MIT OR Apache-2.0 is an SPDX expression, and rpmlint's list lacks SPDX identifiers",
      "explicit-lib-dependency" => "the libgcc dependency comes from the binary's DT_NEEDED"
    }.freeze

    # Exit statuses a finished check can return: lintian exits 2 when it reports tags at its
    # fail-on level (and also, with no tags, when it can't read the package) and 1 on a runtime
    # error; rpmlint exits 64 for errors and 66 when badness exceeds its threshold. Any other
    # status, or a signal, means the check didn't finish, whatever it printed.
    LINTIAN_CHECKED = [0, 2].freeze
    RPMLINT_CHECKED = [0, 64, 66].freeze

    def lint!(dir:, version:)
      Core.section("Linting Linux packages")
      ReleaseArchives::PACKAGE_TARGETS.keys.sort.each do |target|
        deb = ReleaseArchives.deb_name(version, target)
        check!(deb, "lintian", ["lintian", "--tag-display-limit", "0", File.join(dir, deb)], ACCEPTED_LINTIAN_TAGS, LINTIAN_CHECKED) do |output|
          output.scan(/^[EWIXP]: runewarp(?: [^:]+)?: (\S+)/).flatten
        end
        rpm = ReleaseArchives.rpm_name(version, target)
        check!(rpm, "rpmlint", ["rpmlint", File.join(dir, rpm)], ACCEPTED_RPMLINT_TAGS, RPMLINT_CHECKED) do |output|
          Core.die("#{rpm}: rpmlint could not check it:\n#{output.strip}") unless output.match?(/^\s*1 packages and \d+ specfiles checked/)

          output.scan(/^runewarp\.\w+: [EW]: (\S+)/).flatten
        end
      end
      Core.success("Linux packages raise only accepted lintian and rpmlint tags")
    end

    def check!(name, tool, command, accepted, checked_statuses)
      output, status = Open3.capture2e(*command)
      tags = checked_statuses.include?(status.exitstatus) ? yield(output).uniq.sort : []
      # A failing status with no tags is a check that never ran, such as an unreadable package.
      if tags.empty? && !status.success?
        reason = status.exitstatus ? "exit #{status.exitstatus}" : "signal #{status.termsig}"
        Core.die("#{name}: #{tool} could not check it (#{reason}):\n#{output.strip}")
      end

      unexpected = tags - accepted.keys
      Core.die("#{name}: #{tool} reported #{unexpected.join(', ')}, which is not accepted:\n#{output.strip}") unless unexpected.empty?

      Core.note("#{name}: #{tool} accepted: #{tags.join(', ')}") unless tags.empty?
      Core.note("#{name}: #{tool} reported nothing") if tags.empty?
    end
  end
end
