# frozen_string_literal: true

require "json"
require "net/http"
require "uri"

module Runewarp
  module WorkflowHelpers
    module_function

    CHECK_PRODUCER = "github-actions"

    # Accepts a check run only when GitHub Actions produced it for the expected workflow
    # file, event, repository and commit on main. A same-named check from another app or
    # workflow does not count, and every authentic check run must have succeeded.
    def verify_prior_green_ci!(repository:, commit_sha:, token:, check_name:, workflow_path:, workflow_event:)
      Core.section("Verifying prior #{check_name} check")
      Core.note("Commit: #{commit_sha}")
      Core.note("Workflow: #{workflow_path} (#{workflow_event})")

      uri = URI("https://api.github.com/repos/#{repository}/commits/#{commit_sha}/check-runs?check_name=#{URI.encode_www_form_component(check_name)}&filter=latest&per_page=100")
      payload = fetch_json(uri, github_api_request(uri, token), "GitHub check runs for commit #{commit_sha}")
      named = Array(payload["check_runs"]).select { |check_run| check_run["name"] == check_name }
      authentic = named.select do |check_run|
        authentic_check_run?(check_run, repository: repository, commit_sha: commit_sha, token: token, workflow_path: workflow_path, workflow_event: workflow_event)
      end
      Core.note("Ignored #{named.length - authentic.length} #{check_name} check run(s) from other producers or workflows") if authentic.length < named.length

      Core.die("commit #{commit_sha} has no #{check_name} check run from the #{workflow_path} workflow") if authentic.empty?
      Core.die("#{check_name} check for commit #{commit_sha} is not successful") unless authentic.all? { |check_run| check_run["conclusion"] == "success" }

      Core.success("#{check_name} check is green")
    end

    def authentic_check_run?(check_run, repository:, commit_sha:, token:, workflow_path:, workflow_event:)
      return false unless check_run.dig("app", "slug") == CHECK_PRODUCER
      return false unless check_run["head_sha"] == commit_sha

      run_id = workflow_run_id_from_details_url(check_run["details_url"], repository)
      return false if run_id.nil?

      run = workflow_run(repository: repository, run_id: run_id, token: token)
      run["check_suite_id"] == check_run.dig("check_suite", "id") &&
        expected_workflow_run?(run, repository: repository, commit_sha: commit_sha, workflow_path: workflow_path, workflow_event: workflow_event)
    end

    # True when a workflow run is this repository's own run of the expected workflow file
    # and event for the commit on main, not a fork's or another workflow's.
    def expected_workflow_run?(run, repository:, commit_sha:, workflow_path:, workflow_event:)
      run["path"] == workflow_path &&
        run["event"] == workflow_event &&
        run["head_branch"] == "main" &&
        run["head_sha"] == commit_sha &&
        run.dig("repository", "full_name") == repository &&
        run.dig("head_repository", "full_name") == repository
    end

    def workflow_run_id_from_details_url(details_url, repository)
      match = details_url.to_s.match(%r{\Ahttps://github\.com/#{Regexp.escape(repository)}/actions/runs/(\d+)/job/\d+\z})
      match && match[1]
    end

    def workflow_run(repository:, run_id:, token:)
      uri = URI("https://api.github.com/repos/#{repository}/actions/runs/#{run_id}")
      fetch_json(uri, github_api_request(uri, token), "GitHub workflow run #{run_id}")
    end

    def github_api_request(uri, token)
      request = Net::HTTP::Get.new(uri)
      request["Accept"] = "application/vnd.github+json"
      request["Authorization"] = "Bearer #{token}"
      request["X-GitHub-Api-Version"] = "2022-11-28"
      request
    end

    def crates_io_release_exists?(crate_name:, release_version:)
      uri = URI("https://crates.io/api/v1/crates/#{crate_name}/#{release_version}")
      request = Net::HTTP::Get.new(uri)
      request["Accept"] = "application/json"
      request["User-Agent"] = "runewarp-release-check (+https://github.com/runewarp/runewarp)"

      response = http_response(uri, request, "crates.io for #{crate_name} #{release_version}")
      return true if response.code == "200"
      return false if response.code == "404"

      Core.die("failed to query crates.io for #{crate_name} #{release_version}: HTTP #{response.code} #{response.message}")
    end

    # Builds the index from per-architecture sources pinned by digest, then checks that
    # the pushed index holds exactly the image manifests those sources contain.
    def merge_docker_manifest!(docker_tags:, image_repository:, release_version:, source_image_ref:, github_output:)
      tag_args = docker_tags.lines(chomp: true).reject(&:empty?).flat_map { |tag| ["-t", tag] }
      source_image_refs = source_image_ref.lines(chomp: true).reject(&:empty?)
      source_image_refs.each { |ref| ImageLineage.require_digest_ref!(ref, "source image") }

      expected = source_image_refs.each_with_object({}) do |ref, digests|
        source = ImageLineage.platform_digests(inspect_raw_manifest(ref), "source image #{ref}")
        Core.die("source image #{ref} repeats platform #{(digests.keys & source.keys).join(', ')}") unless (digests.keys & source.keys).empty?

        digests.merge!(source)
      end

      Shell.run!(
        "docker",
        "buildx",
        "imagetools",
        "create",
        *tag_args,
        *source_image_refs
      )

      merged_ref = "#{image_repository}:#{release_version}"
      manifest_json = inspect_raw_manifest(merged_ref)
      merged = ImageLineage.platform_digests(manifest_json, "merged index #{merged_ref}")
      Core.die("merged index #{merged_ref} does not contain exactly the source image digests") unless merged == expected

      Core.write_github_output(github_output, "digest", ImageLineage.index_digest(manifest_json))
    end

    def inspect_raw_manifest(image_ref)
      Shell.capture!("docker", "buildx", "imagetools", "inspect", image_ref, "--raw")
    end

    def write_release_summary!(step_summary_path:, workflow_mode:, release_tag:, release_version:, github_ref:, release_source_ref:, release_commit:, image_repository:, docker_tags:, release_notes_path:)
      stripped_tags = docker_tags.lines(chomp: true).reject(&:empty?).map { |tag| tag.delete_prefix("#{image_repository}:") }
      summary = +"## Release workflow\n\n"
      summary << "- Mode: #{workflow_mode}\n"
      summary << "- Release tag: `#{release_tag}`\n"
      summary << "- Release version: `#{release_version}`\n"
      summary << "- Workflow ref: `#{github_ref}`\n"
      summary << "- Release source ref: `#{release_source_ref}`\n"
      summary << "- Release commit: `#{release_commit}`\n"
      summary << "- Docker tags: #{stripped_tags.map { |tag| "`#{tag}`" }.join(', ')}\n"
      summary << "\n## Release notes preview\n\n"
      summary << File.read(release_notes_path, encoding: "utf-8")

      File.open(step_summary_path, "a", encoding: "utf-8") { |handle| handle.write(summary) }
    end

    def github_release_exists?(tag:, repository:)
      Shell.successful?("gh", "release", "view", tag, "--repo", repository)
    end

    def upsert_github_release!(tag:, version:, repository:, notes_path:)
      if github_release_exists?(tag: tag, repository: repository)
        Shell.run!("gh", "release", "edit", tag, "--repo", repository, "--latest", "--title", version, "--notes-file", notes_path)
      else
        Shell.run!("gh", "release", "create", tag, "--repo", repository, "--verify-tag", "--latest", "--title", version, "--notes-file", notes_path)
      end
    end

    def fetch_json(uri, request, label)
      response = http_response(uri, request, label)
      JSON.parse(response.body)
    end

    def http_response(uri, request, label)
      response = Net::HTTP.start(uri.host, uri.port, use_ssl: uri.scheme == "https") do |http|
        http.request(request)
      end

      return response if response.code.start_with?("2") || response.code == "404"

      Core.die("failed to query #{label}: HTTP #{response.code} #{response.message}")
    rescue SocketError, SystemCallError, IOError => error
      Core.die("failed to reach #{label}: #{error.message}")
    end
  end
end
