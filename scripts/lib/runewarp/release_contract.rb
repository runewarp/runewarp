# frozen_string_literal: true

module Runewarp
  # The payload contract a release follows, read from its release source tree: a checkout of
  # the verified release commit. Release archives, Linux packages, AUR recipes and published
  # verification all select their expected layout from it, so automation on a newer commit
  # still packages, verifies and recovers releases cut before a payload change.
  #
  # Each payload change adds one generation to the one before it, keyed by a marker in the
  # release source: :base (binary, docs and one LICENSE), :systemd_units (plus both systemd
  # units) and :dual_license (LICENSE-APACHE and LICENSE-MIT in place of LICENSE).
  module ReleaseContract
    SYSTEMD_SOURCE_DIR = "packaging/systemd"
    SYSTEMD_UNITS = %w[runewarp-endpoint.service runewarp-relay.service].freeze
    SYSTEMD_UNIT_DIR = "/usr/lib/systemd/system"
    # The first version that ships the units. A source at or after it must hold them.
    SYSTEMD_UNITS_SINCE = "0.4.0"

    # The first dual-licensed version. A source at or after it must hold both license files,
    # and an older one only LICENSE.
    DUAL_LICENSE_SINCE = "0.4.0"
    DUAL_LICENSE_FILES = %w[LICENSE-APACHE LICENSE-MIT].freeze
    SINGLE_LICENSE_FILES = %w[LICENSE].freeze

    # generation: :base, :systemd_units or :dual_license. systemd_units: unit name => bytes,
    # sorted by name, empty for :base. license: the SPDX expression. license_files: file
    # name => bytes, sorted by name.
    Contract = Struct.new(:generation, :systemd_units, :license, :license_files, keyword_init: true) do
      def systemd_units?
        !systemd_units.empty?
      end
    end

    module_function

    def for_source(repo_root)
      version = Core.runewarp_version(repo_root) || Core.die("#{repo_root}/Cargo.toml has no package version")
      units = systemd_units(repo_root, version)
      licenses = license_files(repo_root, version)
      return Contract.new(generation: :dual_license, systemd_units: units, license: "MIT OR Apache-2.0", license_files: licenses) if dual_license?(version)

      Contract.new(generation: units.empty? ? :base : :systemd_units, systemd_units: units, license: "Apache-2.0", license_files: licenses)
    end

    # A source without packaging/systemd predates the units, but only if its Cargo version is
    # older than SYSTEMD_UNITS_SINCE, so losing the directory can't pass as an older release.
    # A source with the directory must hold exactly both units.
    def systemd_units(repo_root, version)
      dir = File.join(repo_root, SYSTEMD_SOURCE_DIR)
      unless File.directory?(dir)
        Core.die("#{SYSTEMD_SOURCE_DIR} is required from #{SYSTEMD_UNITS_SINCE} on, but #{version} has none") if since?(version, SYSTEMD_UNITS_SINCE)
        return {}
      end

      present = Dir.children(dir).sort
      missing = SYSTEMD_UNITS - present
      extra = present - SYSTEMD_UNITS
      Core.die("#{SYSTEMD_SOURCE_DIR} is missing #{missing.join(', ')}") unless missing.empty?
      Core.die("#{SYSTEMD_SOURCE_DIR} holds unexpected #{extra.join(', ')}") unless extra.empty?

      SYSTEMD_UNITS.to_h { |unit| [unit, File.binread(File.join(dir, unit))] }
    end

    def license_files(repo_root, version)
      expected = dual_license?(version) ? DUAL_LICENSE_FILES : SINGLE_LICENSE_FILES
      present = (SINGLE_LICENSE_FILES + DUAL_LICENSE_FILES).select { |name| File.file?(File.join(repo_root, name)) }
      unless present == expected
        Core.die("#{version} must hold exactly #{expected.join(', ')}, found #{present.empty? ? 'none' : present.join(', ')}")
      end

      expected.to_h { |name| [name, File.binread(File.join(repo_root, name))] }
    end

    def dual_license?(version)
      since?(version, DUAL_LICENSE_SINCE)
    end

    def since?(version, first)
      (release_number(version) <=> release_number(first)) >= 0
    end

    # MAJOR.MINOR.PATCH as integers, ignoring any pre-release, so 0.4.0-dev counts as 0.4.0.
    def release_number(version)
      version.split(/[-+]/, 2).first.split(".").map { |part| Integer(part, 10) }
    rescue ArgumentError
      Core.die("unsupported version #{version.inspect}")
    end
  end
end
