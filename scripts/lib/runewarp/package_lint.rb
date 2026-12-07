# frozen_string_literal: true

module Runewarp
  # Runs lintian on each .deb and rpmlint on each .rpm and fails on any tag outside the
  # accepted lists below. Every accepted tag is a deliberate property of the nFPM packages,
  # recorded with its reason in docs/release-automation.md; a new tag, such as one about the
  # systemd units, fails until it is fixed or accepted there too.
  module PackageLint
    module_function

    ACCEPTED_LINTIAN_TAGS = {
      "copyright-file-contains-full-apache-2-license" => "the copyright file is the project LICENSE",
      "copyright-not-using-common-license-for-apache2" => "the copyright file is the project LICENSE",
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
      "invalid-license" => "Apache-2.0 is the SPDX identifier, which rpmlint's list lacks",
      "explicit-lib-dependency" => "the libgcc dependency comes from the binary's DT_NEEDED"
    }.freeze

    def lint!(dir:, version:)
      Core.section("Linting Linux packages")
      ReleaseArchives::PACKAGE_TARGETS.keys.sort.each do |target|
        deb = ReleaseArchives.deb_name(version, target)
        check!(deb, "lintian", ["lintian", "--tag-display-limit", "0", File.join(dir, deb)], ACCEPTED_LINTIAN_TAGS) do |output|
          output.scan(/^[EWIXP]: runewarp(?: [^:]+)?: (\S+)/).flatten
        end
        rpm = ReleaseArchives.rpm_name(version, target)
        check!(rpm, "rpmlint", ["rpmlint", File.join(dir, rpm)], ACCEPTED_RPMLINT_TAGS) do |output|
          Core.die("#{rpm}: rpmlint could not check it:\n#{output.strip}") unless output.match?(/^\s*1 packages and \d+ specfiles checked/)

          output.scan(/^runewarp\.\w+: [EW]: (\S+)/).flatten
        end
      end
      Core.success("Linux packages raise only accepted lintian and rpmlint tags")
    end

    def check!(name, tool, command, accepted)
      output, status = Open3.capture2e(*command)
      tags = yield(output).uniq.sort
      Core.die("#{name}: #{tool} could not check it (exit #{status.exitstatus}):\n#{output.strip}") if tags.empty? && !status.success?

      unexpected = tags - accepted.keys
      Core.die("#{name}: #{tool} reported #{unexpected.join(', ')}, which is not accepted:\n#{output.strip}") unless unexpected.empty?

      Core.note("#{name}: #{tool} accepted: #{tags.join(', ')}") unless tags.empty?
      Core.note("#{name}: #{tool} reported nothing") if tags.empty?
    end
  end
end
