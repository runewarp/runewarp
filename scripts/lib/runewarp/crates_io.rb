# frozen_string_literal: true

require "json"

module Runewarp
  module CratesIo
    # The crates.io pause switch. While this is a reason string, CI package readiness and the
    # Release workflow skip `cargo publish`. Core has no git dependencies, so resuming is a
    # deliberate maintainer step: set this to nil.
    PUBLISHING_PAUSE_REASON = "resuming is a separate maintainer step after the h3 fork removal (https://github.com/runewarp/runewarp/issues/526)"

    # Git dependencies tolerated while publishing is paused, keyed by package name. Core no
    # longer uses them; the allowlist goes when the pause is lifted.
    ALLOWED_GIT_DEPENDENCIES = {
      "h3" => "https://github.com/runewarp/h3",
      "h3-quinn" => "https://github.com/runewarp/h3",
      "h3-webtransport" => "https://github.com/runewarp/h3",
      "h3-datagram" => "https://github.com/runewarp/h3"
    }.freeze

    module_function

    def publishing_paused?
      !PUBLISHING_PAUSE_REASON.nil?
    end

    def pause_message(reason = PUBLISHING_PAUSE_REASON)
      "crates.io publishing is paused: #{reason}"
    end

    def allowed_git_dependencies_description
      ALLOWED_GIT_DEPENDENCIES.group_by { |_name, url| url }.map do |url, entries|
        names = entries.map(&:first)
        list = names.length == 1 ? names.first : "#{names[0...-1].join(', ')} and #{names.last}"
        "#{list} from #{url}"
      end.join(", ")
    end

    # Returns "name version (source)" for each git-sourced package in `cargo metadata` JSON that
    # is not allowlisted. Allowlisted names must still come from their allowlisted repository.
    def unexpected_git_dependencies(metadata_json)
      JSON.parse(metadata_json).fetch("packages").filter_map do |package|
        source = package["source"]
        next unless source&.start_with?("git+")

        repository = source.delete_prefix("git+").split(/[?#]/, 2).first
        next if ALLOWED_GIT_DEPENDENCIES[package["name"]] == repository

        "#{package['name']} #{package['version']} (#{source})"
      end
    end
  end
end
