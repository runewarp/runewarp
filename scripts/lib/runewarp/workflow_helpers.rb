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

    IMAGES_WORKFLOW_PATH = ".github/workflows/images.yml"
    IMAGES_JOB_NAME = "Images"
    IMAGE_DIGEST_ANNOTATION = "Image index digest"
    IMAGES_RUN_PAGES = 10

    # Lists the Images runs that built the commit, newest first, with the index digest
    # each recorded. A workflow_run-triggered run is attached to the default-branch tip,
    # not to the commit it builds, so runs are matched by the built commit in their run
    # name. Skipped runs (triggered by other CI completions) are ignored; the latest run
    # that did start must have succeeded and recorded a digest. Older successful runs
    # stay listed so a recovery run can match a version tag promoted from one of them.
    # Each digest comes from the notice annotation that the run's aggregate Images job
    # wrote, which only that job can write.
    def resolve_images_lineage!(repository:, commit_sha:, token:, github_output:)
      Core.section("Resolving trusted Images lineage")
      Core.note("Commit: #{commit_sha}")

      runs = images_runs_for_commit(repository: repository, commit_sha: commit_sha, token: token)
        .reject { |run| run["conclusion"] == "skipped" }
        .sort_by { |run| -run["id"].to_i }
      Core.die("commit #{commit_sha} has no completed Images run from #{IMAGES_WORKFLOW_PATH}") if runs.empty?

      latest = runs.first
      Core.die("latest Images run #{latest['id']} for commit #{commit_sha} concluded #{latest['conclusion'] || latest['status']}") unless latest["conclusion"] == "success"

      lineages = runs.select { |run| run["conclusion"] == "success" }.filter_map do |run|
        digest = recorded_image_digest(repository: repository, run_id: run["id"], token: token, required: run.equal?(latest))
        { "run_id" => run["id"].to_s, "digest" => digest } unless digest.nil?
      end
      lineages.each { |lineage| Core.note("Images run #{lineage['run_id']}: #{lineage['digest']}") }

      Core.write_github_output(github_output, "images_lineages", JSON.generate(lineages))
      Core.success("Images lineage is trusted")
    end

    def images_runs_for_commit(repository:, commit_sha:, token:)
      title = "Images for #{commit_sha}"
      (1..IMAGES_RUN_PAGES).each_with_object([]) do |page, matches|
        uri = URI("https://api.github.com/repos/#{repository}/actions/workflows/images.yml/runs?event=workflow_run&branch=main&per_page=100&page=#{page}")
        runs = Array(fetch_json(uri, github_api_request(uri, token), "Images workflow runs")["workflow_runs"])
        break matches if runs.empty?

        matches.concat(runs.select do |run|
          run["display_title"] == title &&
            run["path"] == IMAGES_WORKFLOW_PATH &&
            run["event"] == "workflow_run" &&
            run["head_branch"] == "main" &&
            run.dig("repository", "full_name") == repository &&
            run.dig("head_repository", "full_name") == repository
        end)
      end
    end

    def recorded_image_digest(repository:, run_id:, token:, required:)
      jobs_uri = URI("https://api.github.com/repos/#{repository}/actions/runs/#{run_id}/jobs?per_page=100")
      jobs = Array(fetch_json(jobs_uri, github_api_request(jobs_uri, token), "jobs for Images run #{run_id}")["jobs"])
      job = jobs.find { |candidate| candidate["name"] == IMAGES_JOB_NAME }
      if job.nil?
        Core.die("Images run #{run_id} has no #{IMAGES_JOB_NAME} job") if required
        return nil
      end

      annotations_uri = URI("https://api.github.com/repos/#{repository}/check-runs/#{job['id']}/annotations?per_page=100")
      annotations = Array(fetch_json(annotations_uri, github_api_request(annotations_uri, token), "annotations for Images run #{run_id}"))
      digests = annotations.select { |annotation| annotation["annotation_level"] == "notice" && annotation["title"] == IMAGE_DIGEST_ANNOTATION }.map { |annotation| annotation["message"].to_s.strip }
      unless digests.length == 1 && digests.first.match?(/\Asha256:[0-9a-f]{64}\z/)
        Core.die("Images run #{run_id} did not record exactly one image index digest") if required
        return nil
      end

      digests.first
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
    # the pushed index lists exactly the manifests those sources list: image manifests
    # per platform and their attestation manifests. The
    # check reads index_image_ref, the commit tag, which only this commit's serialized
    # Images runs write; a mutable tag such as main could move under a concurrent run.
    def merge_docker_manifest!(docker_tags:, index_image_ref:, source_image_ref:, github_output:)
      tag_args = docker_tags.lines(chomp: true).reject(&:empty?).flat_map { |tag| ["-t", tag] }
      source_image_refs = source_image_ref.lines(chomp: true).reject(&:empty?)
      source_image_refs.each { |ref| ImageLineage.require_digest_ref!(ref, "source image") }

      expected = {}
      expected_manifests = []
      source_image_refs.each do |ref|
        raw_source = inspect_raw_manifest(ref)
        source = ImageLineage.platform_digests(raw_source, "source image #{ref}")
        Core.die("source image #{ref} repeats platform #{(expected.keys & source.keys).join(', ')}") unless (expected.keys & source.keys).empty?

        expected.merge!(source)
        expected_manifests.concat(ImageLineage.manifest_digests(raw_source, "source image #{ref}"))
      end

      Shell.run!(
        "docker",
        "buildx",
        "imagetools",
        "create",
        *tag_args,
        *source_image_refs
      )

      manifest_json = inspect_raw_manifest(index_image_ref)
      merged = ImageLineage.platform_digests(manifest_json, "merged index #{index_image_ref}")
      merged_manifests = ImageLineage.manifest_digests(manifest_json, "merged index #{index_image_ref}")
      unless merged == expected && merged_manifests.sort == expected_manifests.sort
        Core.die("merged index #{index_image_ref} does not contain exactly the source image digests")
      end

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
