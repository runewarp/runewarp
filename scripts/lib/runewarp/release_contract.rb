# frozen_string_literal: true

module Runewarp
  # The payload contract a release follows, read from its release source tree: a checkout of
  # the verified release commit. Release archives, Linux packages, AUR recipes and published
  # verification all select their expected layout from it, so automation on a newer commit
  # still packages, verifies and recovers releases cut before a payload change.
  #
  # Each payload change adds one generation, keyed by a marker in the release source. Today
  # there are two: :base (binary and docs) and :systemd_units (plus both systemd units).
  module ReleaseContract
    SYSTEMD_SOURCE_DIR = "packaging/systemd"
    SYSTEMD_UNITS = %w[runewarp-endpoint.service runewarp-relay.service].freeze
    SYSTEMD_UNIT_DIR = "/usr/lib/systemd/system"
    # The first version that ships the units. A source at or after it must hold them.
    SYSTEMD_UNITS_SINCE = "0.4.0"

    # generation: :base or :systemd_units. systemd_units: unit name => bytes, sorted by name,
    # empty for :base.
    Contract = Struct.new(:generation, :systemd_units, keyword_init: true) do
      def systemd_units?
        !systemd_units.empty?
      end
    end

    module_function

    # A source without packaging/systemd predates the units, but only if its Cargo version is
    # older than SYSTEMD_UNITS_SINCE, so losing the directory can't pass as an older release.
    # A source with the directory must hold exactly both units.
    def for_source(repo_root)
      dir = File.join(repo_root, SYSTEMD_SOURCE_DIR)
      unless File.directory?(dir)
        version = Core.runewarp_version(repo_root) || Core.die("#{repo_root}/Cargo.toml has no package version")
        if (release_number(version) <=> release_number(SYSTEMD_UNITS_SINCE)) >= 0
          Core.die("#{SYSTEMD_SOURCE_DIR} is required from #{SYSTEMD_UNITS_SINCE} on, but #{version} has none")
        end
        return Contract.new(generation: :base, systemd_units: {})
      end

      present = Dir.children(dir).sort
      missing = SYSTEMD_UNITS - present
      extra = present - SYSTEMD_UNITS
      Core.die("#{SYSTEMD_SOURCE_DIR} is missing #{missing.join(', ')}") unless missing.empty?
      Core.die("#{SYSTEMD_SOURCE_DIR} holds unexpected #{extra.join(', ')}") unless extra.empty?

      units = SYSTEMD_UNITS.to_h { |unit| [unit, File.binread(File.join(dir, unit))] }
      Contract.new(generation: :systemd_units, systemd_units: units)
    end

    # MAJOR.MINOR.PATCH as integers, ignoring any pre-release, so 0.4.0-dev counts as 0.4.0.
    def release_number(version)
      version.split(/[-+]/, 2).first.split(".").map { |part| Integer(part, 10) }
    rescue ArgumentError
      Core.die("unsupported version #{version.inspect}")
    end
  end
end
