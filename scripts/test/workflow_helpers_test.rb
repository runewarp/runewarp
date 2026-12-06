# frozen_string_literal: true

require_relative "support/test_helper"
require_relative "support/image_fixtures"
require_relative "../lib/runewarp"

class WorkflowHelpersTest < Minitest::Test
  AMD64_IMAGE = ImageFixtures.digest("amd64-image")
  ARM64_IMAGE = ImageFixtures.digest("arm64-image")
  AMD64_SOURCE = ImageFixtures.image_index("linux/amd64" => AMD64_IMAGE)
  ARM64_SOURCE = ImageFixtures.image_index("linux/arm64" => ARM64_IMAGE)
  AMD64_SOURCE_REF = "docker.io/runewarp/runewarp@#{ImageFixtures.index_digest(AMD64_SOURCE)}"
  ARM64_SOURCE_REF = "docker.io/runewarp/runewarp@#{ImageFixtures.index_digest(ARM64_SOURCE)}"

  def with_merge_registry(merged_index)
    shell_singleton = Runewarp::Shell.singleton_class
    original_run = shell_singleton.instance_method(:run!)
    original_capture = shell_singleton.instance_method(:capture!)
    created = []
    raw_by_ref = { AMD64_SOURCE_REF => AMD64_SOURCE, ARM64_SOURCE_REF => ARM64_SOURCE, "docker.io/runewarp/runewarp:1234567890ab" => merged_index }

    shell_singleton.define_method(:run!) do |*command, **_options|
      created << command
      true
    end
    shell_singleton.define_method(:capture!) do |*command, **_options|
      raw_by_ref.fetch(command[4])
    end

    Dir.mktmpdir do |temp_dir|
      output_path = File.join(temp_dir, "github-output")
      yield created, output_path
    end
  ensure
    shell_singleton.define_method(:run!, original_run)
    shell_singleton.define_method(:capture!, original_capture)
  end

  def merge_main_image!(output_path, source_image_ref: "#{AMD64_SOURCE_REF}\n#{ARM64_SOURCE_REF}\n")
    Runewarp::WorkflowHelpers.merge_docker_manifest!(
      docker_tags: "docker.io/runewarp/runewarp:main\ndocker.io/runewarp/runewarp:1234567890ab\n",
      index_image_ref: "docker.io/runewarp/runewarp:1234567890ab",
      source_image_ref: source_image_ref,
      github_output: output_path
    )
  end

  def test_merge_docker_manifest_builds_the_index_from_the_smoked_digests
    merged = ImageFixtures.image_index("linux/amd64" => AMD64_IMAGE, "linux/arm64" => ARM64_IMAGE)

    with_merge_registry(merged) do |created, output_path|
      merge_main_image!(output_path)

      assert_equal(
        [[
          "docker", "buildx", "imagetools", "create",
          "-t", "docker.io/runewarp/runewarp:main",
          "-t", "docker.io/runewarp/runewarp:1234567890ab",
          AMD64_SOURCE_REF,
          ARM64_SOURCE_REF
        ]],
        created
      )
      assert_file_has_line(output_path, "digest=#{ImageFixtures.index_digest(merged)}")
    end
  end

  def test_merge_docker_manifest_rejects_tag_sources
    with_merge_registry("{}") do |created, output_path|
      error = assert_raises(Runewarp::Error) do
        merge_main_image!(output_path, source_image_ref: "docker.io/runewarp/runewarp:1234567890ab-amd64\n#{ARM64_SOURCE_REF}\n")
      end

      assert_includes(error.message, "source image docker.io/runewarp/runewarp:1234567890ab-amd64 must be pinned by sha256 digest")
      assert_empty(created)
    end
  end

  def test_merge_docker_manifest_rejects_a_merged_index_that_differs_from_the_sources
    swapped = ImageFixtures.image_index("linux/amd64" => AMD64_IMAGE, "linux/arm64" => ImageFixtures.digest("other-arm64-image"))

    with_merge_registry(swapped) do |_created, output_path|
      error = assert_raises(Runewarp::Error) { merge_main_image!(output_path) }

      assert_includes(error.message, "merged index docker.io/runewarp/runewarp:1234567890ab does not contain exactly the source image digests")
      refute(File.exist?(output_path))
    end
  end

  def test_merge_docker_manifest_rejects_a_merged_index_with_other_attestations
    merged = JSON.parse(ImageFixtures.image_index("linux/amd64" => AMD64_IMAGE, "linux/arm64" => ARM64_IMAGE))
    merged["manifests"][1]["digest"] = ImageFixtures.digest("forged-attestation")

    with_merge_registry(JSON.generate(merged)) do |_created, output_path|
      error = assert_raises(Runewarp::Error) { merge_main_image!(output_path) }

      assert_includes(error.message, "does not contain exactly the source image digests")
      refute(File.exist?(output_path))
    end
  end

  COMMIT_SHA = "1234567890abcdef1234567890abcdef12345678"

  def authentic_check_run(name: "CI", run_id: 101, suite_id: 201, conclusion: "success")
    {
      "name" => name,
      "head_sha" => COMMIT_SHA,
      "conclusion" => conclusion,
      "app" => { "slug" => "github-actions" },
      "check_suite" => { "id" => suite_id },
      "details_url" => "https://github.com/runewarp/runewarp/actions/runs/#{run_id}/job/9#{run_id}"
    }
  end

  def workflow_run(id: 101, suite_id: 201, path: ".github/workflows/ci.yml", event: "push", head_sha: COMMIT_SHA, repository: "runewarp/runewarp")
    {
      "id" => id,
      "path" => path,
      "event" => event,
      "head_branch" => "main",
      "head_sha" => head_sha,
      "check_suite_id" => suite_id,
      "repository" => { "full_name" => repository },
      "head_repository" => { "full_name" => repository }
    }
  end

  def with_github_api(check_runs:, workflow_runs: [])
    helper_singleton = Runewarp::WorkflowHelpers.singleton_class
    original_fetch_json = helper_singleton.instance_method(:fetch_json)
    requests = []

    helper_singleton.define_method(:fetch_json) do |uri, request, _label|
      requests << [uri, request]
      case uri.path
      when %r{/commits/#{COMMIT_SHA}/check-runs\z}
        { "check_runs" => check_runs }
      when %r{/actions/runs/(\d+)\z}
        run_id = Regexp.last_match(1).to_i
        workflow_runs.find { |run| run["id"] == run_id } || flunk("unexpected workflow run lookup #{run_id}")
      else
        flunk("unexpected GitHub API request #{uri}")
      end
    end

    yield requests
  ensure
    helper_singleton.define_method(:fetch_json, original_fetch_json)
  end

  def verify_ci_check!
    Runewarp::WorkflowHelpers.verify_prior_green_ci!(
      repository: "runewarp/runewarp",
      commit_sha: COMMIT_SHA,
      token: "test-token",
      check_name: "CI",
      workflow_path: ".github/workflows/ci.yml",
      workflow_event: "push"
    )
  end

  def test_verify_prior_green_ci_accepts_the_authentic_check_for_the_commit
    with_github_api(check_runs: [authentic_check_run], workflow_runs: [workflow_run]) do |requests|
      verify_ci_check!

      check_runs_uri, check_runs_request = requests.first
      assert_includes(check_runs_uri.to_s, "check_name=CI")
      assert_equal("Bearer test-token", check_runs_request["Authorization"])
    end
  end

  def test_verify_prior_green_ci_ignores_successful_checks_from_other_producers
    foreign = authentic_check_run(run_id: 102, suite_id: 202).merge("app" => { "slug" => "someone-elses-app" })

    with_github_api(check_runs: [foreign, authentic_check_run], workflow_runs: [workflow_run]) do
      verify_ci_check!
    end
  end

  def test_verify_prior_green_ci_rejects_a_failed_authentic_check_beside_a_foreign_success
    foreign = authentic_check_run(run_id: 102, suite_id: 202).merge("app" => { "slug" => "someone-elses-app" })
    failed = authentic_check_run(conclusion: "failure")

    with_github_api(check_runs: [foreign, failed], workflow_runs: [workflow_run]) do
      error = assert_raises(Runewarp::Error) { verify_ci_check! }
      assert_includes(error.message, "CI check for commit #{COMMIT_SHA} is not successful")
    end
  end

  def test_verify_prior_green_ci_rejects_a_missing_authentic_check
    foreign = authentic_check_run(run_id: 102, suite_id: 202).merge("app" => { "slug" => "someone-elses-app" })

    with_github_api(check_runs: [foreign]) do
      error = assert_raises(Runewarp::Error) { verify_ci_check! }
      assert_includes(error.message, "commit #{COMMIT_SHA} has no CI check run from the .github/workflows/ci.yml workflow")
    end
  end

  def test_verify_prior_green_ci_ignores_unrelated_successful_workflows
    other_workflow = authentic_check_run(run_id: 103, suite_id: 203)
    other_event = authentic_check_run(run_id: 104, suite_id: 204)
    other_suite = authentic_check_run(run_id: 105, suite_id: 205)
    other_commit = authentic_check_run(run_id: 106, suite_id: 206)
    other_repository = authentic_check_run(run_id: 107, suite_id: 207)

    with_github_api(
      check_runs: [other_workflow, other_event, other_suite, other_commit, other_repository],
      workflow_runs: [
        workflow_run(id: 103, suite_id: 203, path: ".github/workflows/lookalike.yml"),
        workflow_run(id: 104, suite_id: 204, event: "pull_request"),
        workflow_run(id: 105, suite_id: 999),
        workflow_run(id: 106, suite_id: 206, head_sha: "f" * 40),
        workflow_run(id: 107, suite_id: 207, repository: "someone/fork")
      ]
    ) do
      error = assert_raises(Runewarp::Error) { verify_ci_check! }
      assert_includes(error.message, "has no CI check run from the .github/workflows/ci.yml workflow")
    end
  end

  def verify_nix_check!
    Runewarp::WorkflowHelpers.verify_prior_green_ci!(
      repository: "runewarp/runewarp",
      commit_sha: COMMIT_SHA,
      token: "test-token",
      check_name: "Nix",
      workflow_path: ".github/workflows/nix.yml",
      workflow_event: "push"
    )
  end

  def test_verify_prior_green_nix_accepts_authentic_push_check_and_ignores_pr_runs
    pr_run = authentic_check_run(name: "Nix", run_id: 111, suite_id: 211)
    push_run = authentic_check_run(name: "Nix", run_id: 112, suite_id: 212)

    with_github_api(
      check_runs: [pr_run, push_run],
      workflow_runs: [
        workflow_run(id: 111, suite_id: 211, path: ".github/workflows/nix.yml", event: "pull_request"),
        workflow_run(id: 112, suite_id: 212, path: ".github/workflows/nix.yml", event: "push")
      ]
    ) do |requests|
      verify_nix_check!

      check_runs_uri, = requests.first
      assert_includes(check_runs_uri.to_s, "check_name=Nix")
    end
  end

  def test_verify_prior_green_nix_rejects_missing_push_check
    pr_run = authentic_check_run(name: "Nix", run_id: 111, suite_id: 211)

    with_github_api(
      check_runs: [pr_run],
      workflow_runs: [
        workflow_run(id: 111, suite_id: 211, path: ".github/workflows/nix.yml", event: "pull_request")
      ]
    ) do
      error = assert_raises(Runewarp::Error) { verify_nix_check! }
      assert_includes(error.message, "commit #{COMMIT_SHA} has no Nix check run from the .github/workflows/nix.yml workflow")
    end
  end

  INDEX_DIGEST = ImageFixtures.digest("merged-index")

  def images_run(id:, conclusion: "success", title: "Images for #{COMMIT_SHA}", path: ".github/workflows/images.yml", head_repository: "runewarp/runewarp")
    {
      "id" => id,
      "path" => path,
      "event" => "workflow_run",
      "head_branch" => "main",
      "head_sha" => "f" * 40,
      "display_title" => title,
      "conclusion" => conclusion,
      "repository" => { "full_name" => "runewarp/runewarp" },
      "head_repository" => { "full_name" => head_repository }
    }
  end

  def digest_annotation(digest = INDEX_DIGEST)
    { "annotation_level" => "notice", "title" => "Image index digest", "message" => digest }
  end

  def with_images_api(runs:, annotations: { 300 => [digest_annotation] })
    helper_singleton = Runewarp::WorkflowHelpers.singleton_class
    original_fetch_json = helper_singleton.instance_method(:fetch_json)

    helper_singleton.define_method(:fetch_json) do |uri, _request, _label|
      case uri.path
      when %r{/actions/workflows/images\.yml/runs\z}
        page = URI.decode_www_form(uri.query).to_h.fetch("page").to_i
        { "workflow_runs" => page == 1 ? runs : [] }
      when %r{/actions/runs/(\d+)/jobs\z}
        run_id = Regexp.last_match(1).to_i
        { "jobs" => [{ "id" => run_id + 1000, "name" => "Merge trusted Docker Hub image lineage" }, { "id" => run_id, "name" => "Images" }] }
      when %r{/check-runs/(\d+)/annotations\z}
        annotations.fetch(Regexp.last_match(1).to_i) { flunk("unexpected annotation lookup #{uri}") }
      else
        flunk("unexpected GitHub API request #{uri}")
      end
    end

    Dir.mktmpdir { |temp_dir| yield File.join(temp_dir, "github-output") }
  ensure
    helper_singleton.define_method(:fetch_json, original_fetch_json)
  end

  def resolve_images_lineage!(output_path)
    Runewarp::WorkflowHelpers.resolve_images_lineage!(repository: "runewarp/runewarp", commit_sha: COMMIT_SHA, token: "test-token", github_output: output_path)
  end

  def test_images_lineage_comes_from_the_latest_successful_images_run_for_the_built_commit
    with_images_api(runs: [images_run(id: 300), images_run(id: 250, conclusion: "failure")]) do |output_path|
      resolve_images_lineage!(output_path)

      assert_file_has_line(output_path, "images_lineages=#{JSON.generate([{ 'run_id' => '300', 'digest' => INDEX_DIGEST }])}")
    end
  end

  def test_images_lineage_lists_older_successful_runs_for_recovery
    older_digest = ImageFixtures.digest("older-index")
    annotations = { 300 => [digest_annotation], 200 => [digest_annotation(older_digest)], 100 => [] }

    with_images_api(runs: [images_run(id: 100), images_run(id: 300), images_run(id: 200)], annotations: annotations) do |output_path|
      resolve_images_lineage!(output_path)

      expected = [{ "run_id" => "300", "digest" => INDEX_DIGEST }, { "run_id" => "200", "digest" => older_digest }]
      assert_file_has_line(output_path, "images_lineages=#{JSON.generate(expected)}")
    end
  end

  def test_images_lineage_ignores_skipped_runs_triggered_by_other_ci_completions
    with_images_api(runs: [images_run(id: 310, conclusion: "skipped"), images_run(id: 300)]) do |output_path|
      resolve_images_lineage!(output_path)

      assert_file_has_line(output_path, "images_lineages=#{JSON.generate([{ 'run_id' => '300', 'digest' => INDEX_DIGEST }])}")
    end
  end

  def test_images_lineage_rejects_a_failed_latest_images_run
    with_images_api(runs: [images_run(id: 310, conclusion: "failure"), images_run(id: 300)]) do |output_path|
      error = assert_raises(Runewarp::Error) { resolve_images_lineage!(output_path) }

      assert_includes(error.message, "latest Images run 310 for commit #{COMMIT_SHA} concluded failure")
    end
  end

  def test_images_lineage_ignores_unrelated_successful_workflows
    unrelated = [
      images_run(id: 301, title: "Images for #{'f' * 40}"),
      images_run(id: 302, path: ".github/workflows/lookalike.yml"),
      images_run(id: 303, head_repository: "someone/fork")
    ]

    with_images_api(runs: unrelated) do |output_path|
      error = assert_raises(Runewarp::Error) { resolve_images_lineage!(output_path) }

      assert_includes(error.message, "commit #{COMMIT_SHA} has no completed Images run")
    end
  end

  def test_images_lineage_requires_exactly_one_digest_annotation
    with_images_api(runs: [images_run(id: 300)], annotations: { 300 => [] }) do |output_path|
      error = assert_raises(Runewarp::Error) { resolve_images_lineage!(output_path) }

      assert_includes(error.message, "Images run 300 did not record exactly one image index digest")
    end
  end

  def test_write_release_summary_includes_candidate_image_digest_when_provided
    Dir.mktmpdir do |temp_dir|
      summary_path = File.join(temp_dir, "summary.md")
      notes_path = File.join(temp_dir, "notes.md")
      File.write(notes_path, "Release notes body\n", encoding: "utf-8")

      Runewarp::WorkflowHelpers.write_release_summary!(
        step_summary_path: summary_path,
        workflow_mode: "candidate",
        release_tag: "v0.3.0",
        release_version: "0.3.0",
        github_ref: "refs/tags/v0.3.0",
        release_source_ref: "v0.3.0",
        release_commit: COMMIT_SHA,
        image_repository: "docker.io/runewarp/runewarp",
        docker_tags: "docker.io/runewarp/runewarp:0.3.0\ndocker.io/runewarp/runewarp:latest\n",
        release_notes_path: notes_path,
        candidate_image_digest: INDEX_DIGEST
      )

      summary = File.read(summary_path, encoding: "utf-8")
      assert_includes(summary, "- Mode: candidate\n")
      assert_includes(summary, "- Candidate image digest: `docker.io/runewarp/runewarp@#{INDEX_DIGEST}`\n")
    end
  end

  def test_crates_io_release_exists_sets_the_data_access_user_agent
    helper_singleton = Runewarp::WorkflowHelpers.singleton_class
    original_http_response = helper_singleton.instance_method(:http_response)
    captured_request = nil

    helper_singleton.define_method(:http_response) do |_uri, request, _label|
      captured_request = request
      Struct.new(:code, :message).new("404", "Not Found")
    end

    exists = Runewarp::WorkflowHelpers.crates_io_release_exists?(crate_name: "runewarp", release_version: "0.2.0")

    refute(exists)
    assert_equal("application/json", captured_request["Accept"])
    assert_equal("runewarp-release-check (+https://github.com/runewarp/runewarp)", captured_request["User-Agent"])
  ensure
    helper_singleton.define_method(:http_response, original_http_response)
  end
end
