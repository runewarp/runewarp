# frozen_string_literal: true

require_relative "support/test_helper"
require_relative "../lib/runewarp"

class DockerHubTest < Minitest::Test
  def test_missing_tag_writes_exists_false
    Dir.mktmpdir do |temp_dir|
      github_output = File.join(temp_dir, "github-output")

      result = run_command(
        "ruby",
        ruby_script("scripts", "check-docker-hub-tag"),
        "--image-ref",
        "docker.io/runewarp/runewarp:0.1.0",
        env: {
          "GITHUB_OUTPUT" => github_output,
          "RUNEWARP_DOCKER_HUB_STATUS_OVERRIDE" => "404"
        }
      )

      assert(result.success?, result.stderr)
      assert_file_has_line(github_output, "exists=false")
      assert_equal("exists=false\n", result.stdout)
    end
  end

  def test_existing_tag_writes_exists_true
    Dir.mktmpdir do |temp_dir|
      github_output = File.join(temp_dir, "github-output")

      result = run_command(
        "ruby",
        ruby_script("scripts", "check-docker-hub-tag"),
        "--image-ref",
        "docker.io/runewarp/runewarp:0.1.0",
        env: {
          "GITHUB_OUTPUT" => github_output,
          "RUNEWARP_DOCKER_HUB_STATUS_OVERRIDE" => "200"
        }
      )

      assert(result.success?, result.stderr)
      assert_file_has_line(github_output, "exists=true")
      assert_equal("exists=true\n", result.stdout)
    end
  end

  FakeResponse = Struct.new(:code, :message, :body)

  def test_client_paginates_tags_across_next_urls
    requests = []
    requester = lambda do |uri, request|
      requests << [request.method, uri.to_s]
      case uri.to_s
      when "https://hub.docker.com/v2/namespaces/runewarp/repositories/runewarp/tags?page_size=100"
        FakeResponse.new("200", "OK", JSON.generate(
          "results" => [{ "name" => "main", "digest" => "sha256:#{'a' * 64}" }],
          "next" => "https://hub.docker.com/v2/namespaces/runewarp/repositories/runewarp/tags?page=2&page_size=100"
        ))
      when "https://hub.docker.com/v2/namespaces/runewarp/repositories/runewarp/tags?page=2&page_size=100"
        FakeResponse.new("200", "OK", JSON.generate(
          "results" => [{ "name" => "0123456789ab", "digest" => "sha256:#{'b' * 64}" }],
          "next" => nil
        ))
      else
        raise "unexpected URL: #{uri}"
      end
    end

    client = Runewarp::DockerHub::Client.new(namespace: "runewarp", repository: "runewarp", requester: requester)
    tags = client.list_tags

    assert_equal(%w[main 0123456789ab], tags.map { |tag| tag["name"] })
    assert_equal(
      [
        ["GET", "https://hub.docker.com/v2/namespaces/runewarp/repositories/runewarp/tags?page_size=100"],
        ["GET", "https://hub.docker.com/v2/namespaces/runewarp/repositories/runewarp/tags?page=2&page_size=100"]
      ],
      requests
    )
  end

  def test_client_authenticates_and_deletes_tag_by_name
    requests = []
    requester = lambda do |uri, request|
      requests << [request.method, uri.to_s, request["Authorization"], request.body]
      case uri.to_s
      when "https://hub.docker.com/v2/auth/token"
        FakeResponse.new("200", "OK", JSON.generate("access_token" => "jwt-secret-token"))
      when "https://hub.docker.com/v2/namespaces/runewarp/repositories/runewarp/tags/0123456789ab/"
        FakeResponse.new("204", "No Content", "")
      else
        raise "unexpected URL: #{uri}"
      end
    end

    client = Runewarp::DockerHub::Client.new(namespace: "runewarp", repository: "runewarp", requester: requester)
    token = client.authenticate(username: "runewarpbot", token: "dckr_pat_example")
    client.delete_tag("0123456789ab", auth_token: token)

    assert_equal("jwt-secret-token", token)
    assert_equal("POST", requests[0][0])
    assert_equal("https://hub.docker.com/v2/auth/token", requests[0][1])
    assert_equal({ "identifier" => "runewarpbot", "secret" => "dckr_pat_example" }, JSON.parse(requests[0][3]))
    assert_equal(["DELETE", "https://hub.docker.com/v2/namespaces/runewarp/repositories/runewarp/tags/0123456789ab/", "Bearer jwt-secret-token", nil], requests[1])
  end

  def test_client_fetches_manifest_digests_from_oci_registry
    requester = lambda do |uri, request|
      case uri.to_s
      when "https://auth.docker.io/token?service=registry.docker.io&scope=repository:runewarp/runewarp:pull"
        FakeResponse.new("200", "OK", JSON.generate("token" => "reg-token"))
      when "https://registry-1.docker.io/v2/runewarp/runewarp/manifests/sha256:#{'c' * 64}"
        assert_equal("Bearer reg-token", request["Authorization"])
        FakeResponse.new("200", "OK", JSON.generate(
          "manifests" => [
            { "digest" => "sha256:#{'1' * 64}", "platform" => { "os" => "linux", "architecture" => "amd64" } },
            { "digest" => "sha256:#{'2' * 64}", "platform" => { "os" => "linux", "architecture" => "arm64" } }
          ]
        ))
      else
        raise "unexpected URL: #{uri}"
      end
    end

    client = Runewarp::DockerHub::Client.new(namespace: "runewarp", repository: "runewarp", requester: requester)
    digests = client.manifest_digests("sha256:#{'c' * 64}")

    assert_equal(["sha256:#{'1' * 64}", "sha256:#{'2' * 64}"], digests)
  end

  def test_client_fetches_single_arch_manifest_digest_and_returns_empty_on_404
    single_digest = "sha256:#{'d' * 64}"
    missing_digest = "sha256:#{'e' * 64}"
    requester = lambda do |uri, _request|
      case uri.to_s
      when "https://auth.docker.io/token?service=registry.docker.io&scope=repository:runewarp/runewarp:pull"
        FakeResponse.new("200", "OK", JSON.generate("token" => "reg-token"))
      when "https://registry-1.docker.io/v2/runewarp/runewarp/manifests/#{single_digest}"
        FakeResponse.new("200", "OK", JSON.generate(
          "schemaVersion" => 2,
          "config" => { "digest" => "sha256:#{'9' * 64}" },
          "layers" => [{ "digest" => "sha256:#{'8' * 64}" }]
        ))
      when "https://registry-1.docker.io/v2/runewarp/runewarp/manifests/#{missing_digest}"
        FakeResponse.new("404", "Not Found", "")
      else
        raise "unexpected URL: #{uri}"
      end
    end

    client = Runewarp::DockerHub::Client.new(namespace: "runewarp", repository: "runewarp", requester: requester)
    assert_equal([single_digest], client.manifest_digests(single_digest))
    assert_equal([], client.manifest_digests(missing_digest))
  end
end
