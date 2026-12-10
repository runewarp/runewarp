# frozen_string_literal: true

require "digest"
require "openssl"

require_relative "support/test_helper"
require_relative "../lib/runewarp"

class DockerExampleTest < Minitest::Test
  ENDPOINT_KEY = OpenSSL::PKey::EC.generate("prime256v1")
  ENDPOINT_KEY_PEM = ENDPOINT_KEY.private_to_pem
  ENDPOINT_IDENTITY = "rwid_#{Digest::SHA256.hexdigest(ENDPOINT_KEY.public_to_der)}"

  def test_readme_describes_prepare_without_a_manual_reproduction_script
    readme = File.read(File.join(REPO_ROOT, "examples", "docker", "README.md"), encoding: "utf-8")

    assert_includes(readme, "runewarp relay cert --hostname tunnel.example.test")
    assert_includes(readme, "runewarp identity init")
    assert_includes(readme, "normal operator setup")
    refute_includes(readme, "docker run --rm")
    refute_includes(readme, "mkdir -p \\")
  end

  def test_entrypoint_shows_prepare_and_smoke_subcommands
    result = run_command(ruby_script("scripts", "docker-example"), "--help")

    refute(result.success?)
    assert_includes(result.stderr, "usage: docker-example <prepare|smoke> [--image-ref IMAGE_REF]")
  end

  def with_path(path)
    original_path = ENV["PATH"]
    ENV["PATH"] = "#{path}:#{original_path}"
    yield
  ensure
    ENV["PATH"] = original_path
  end

  def write_executable(path, content)
    File.write(path, content, encoding: "utf-8")
    File.chmod(0o755, path)
  end

  def write_example_fixture(example_dir)
    FileUtils.mkdir_p(example_dir)
    File.write(File.join(example_dir, "docker-compose.yml"), "services: {}\n", encoding: "utf-8")
  end

  def write_docker_stub(bin_dir, example_dir, commands_file: nil)
    write_executable(
      File.join(bin_dir, "docker"),
      <<~RUBY
        #!/usr/bin/env ruby
        require "fileutils"

        example_dir = ENV.fetch("TEST_EXAMPLE_DIR")
        commands_file = #{commands_file.inspect}
        args = ARGV.dup
        File.open(commands_file, "a", encoding: "utf-8") { |handle| handle.puts(args.join(" ")) } unless commands_file.nil?

        RELAY_FILES = {
          "/tmp/runewarp-data/runewarp/relay.crt" => "relay cert\\n",
          "/tmp/runewarp-data/runewarp/relay.key" => "relay key\\n"
        }.freeze

        ENDPOINT_FILES = {
          "/tmp/runewarp-data/runewarp/identity.key" => #{ENDPOINT_KEY_PEM.inspect}
        }.freeze

        def container_state_path(example_dir)
          File.join(example_dir, "fake-containers")
        end

        def write_container_files(example_dir, container_id, files)
          base = File.join(container_state_path(example_dir), container_id)
          files.each do |path, content|
            full_path = File.join(base, path.sub(%r{\\A/}, ""))
            FileUtils.mkdir_p(File.dirname(full_path))
            File.write(full_path, content, encoding: "utf-8")
          end
        end

        def copy_from_container(example_dir, source, destination)
          container_id, container_path = source.split(":", 2)
          source_path = File.join(container_state_path(example_dir), container_id, container_path.sub(%r{\\A/}, ""))
          FileUtils.mkdir_p(File.dirname(destination))
          FileUtils.cp(source_path, destination)
        end

        case args[0]
        when "compose"
          command = args[1] == "version" ? "version" : args[3]
          case command
          when "version", "down", "up", "kill"
            exit 0
          when "logs"
            role = args.last
            $stdout.puts("\#{role}-1  | 2026-01-01T00:00:00Z  INFO \#{role} config reload: outcome=\#{ENV.fetch("TEST_RELOAD_OUTCOME", "unchanged")}") if %w[relay endpoint].include?(role)
            exit 0
          when "exec"
            shell_command = args.last
            case shell_command
            when /\\Atest -f /
              exit 0
            when /\\Acat /
              $stdout.write("fake root ca\\n")
              exit 0
            end
          end
        when "build"
          exit 0
        when "buildx"
          exit 0
        when "create"
          container_id = "container-\#{args.last.gsub(/[^a-z-]/, "-")}"
          if args.include?("relay") && args.include?("cert")
            write_container_files(example_dir, container_id, RELAY_FILES)
            $stdout.puts(container_id)
            exit 0
          end
          if args.include?("identity") && args.include?("init")
            write_container_files(example_dir, container_id, ENDPOINT_FILES)
            $stdout.puts(container_id)
            exit 0
          end
        when "start", "rm"
          exit 0
        when "cp"
          copy_from_container(example_dir, args[1], args[2])
          exit 0
        end

        abort("unexpected docker invocation: \#{args.inspect}")
      RUBY
    )
  end

  def write_curl_stub(bin_dir)
    write_executable(
      File.join(bin_dir, "curl"),
      <<~RUBY
        #!/usr/bin/env ruby
        url = ARGV.last
        body = case url
               when "https://app.example.test:8443/"
                 "app.example.test via runewarp\\n"
               when "https://api.example.test:8443/"
                 "api.example.test via runewarp\\n"
               else
                 abort("unexpected curl url: \#{url}")
               end
        $stdout.write(body)
      RUBY
    )
  end

  def test_smoke_accepts_trailing_newline_in_curl_body
    Dir.mktmpdir do |temp_dir|
      example_dir = File.join(temp_dir, "example")
      bin_dir = File.join(temp_dir, "bin")
      FileUtils.mkdir_p(bin_dir)
      write_example_fixture(example_dir)
      write_docker_stub(bin_dir, example_dir)
      write_curl_stub(bin_dir)

      with_path(bin_dir) do
        ENV["TEST_EXAMPLE_DIR"] = example_dir
        Runewarp::DockerExample.smoke(example_dir: example_dir, repo_root: REPO_ROOT)
      ensure
        ENV.delete("TEST_EXAMPLE_DIR")
      end
    end
  end

  # The image runs runewarp as PID 1: the smoke proves SIGHUP reaches its reload handler.
  def test_smoke_sends_sighup_to_each_role_and_waits_for_its_reload
    Dir.mktmpdir do |temp_dir|
      example_dir = File.join(temp_dir, "example")
      bin_dir = File.join(temp_dir, "bin")
      commands_file = File.join(temp_dir, "commands.log")
      FileUtils.mkdir_p(bin_dir)
      write_example_fixture(example_dir)
      write_docker_stub(bin_dir, example_dir, commands_file: commands_file)
      write_curl_stub(bin_dir)

      with_path(bin_dir) do
        ENV["TEST_EXAMPLE_DIR"] = example_dir
        Runewarp::DockerExample.smoke(example_dir: example_dir, repo_root: REPO_ROOT)
      ensure
        ENV.delete("TEST_EXAMPLE_DIR")
      end

      commands = File.readlines(commands_file, chomp: true)
      %w[relay endpoint].each do |role|
        kill = commands.index { |command| command.end_with?("kill --signal HUP #{role}") }
        refute_nil(kill, commands.join("\n"))
        assert(commands[kill..].any? { |command| command.end_with?("logs --no-color #{role}") })
      end
    end
  end

  def test_prepare_stages_runtime_material_without_source_data_directories
    Dir.mktmpdir do |temp_dir|
      example_dir = File.join(temp_dir, "example")
      bin_dir = File.join(temp_dir, "bin")
      FileUtils.mkdir_p(bin_dir)
      write_example_fixture(example_dir)
      write_docker_stub(bin_dir, example_dir)

      with_path(bin_dir) do
        ENV["TEST_EXAMPLE_DIR"] = example_dir
        Runewarp::DockerExample.prepare(example_dir: example_dir, repo_root: REPO_ROOT, reset_requested: false)
      ensure
        ENV.delete("TEST_EXAMPLE_DIR")
      end

      assert_path_exists(File.join(example_dir, "generated", "relay", "data", "runewarp", "relay.crt"))
      assert_path_exists(File.join(example_dir, "generated", "relay", "data", "runewarp", "relay.key"))
      endpoint_data_dir = File.join(example_dir, "generated", "endpoint", "data", "runewarp")
      assert_equal(["identity.key", "relay.crt"], Dir.children(endpoint_data_dir).sort)
      # Both services are configured through environment variables alone.
      refute_path_exists(File.join(example_dir, "generated", "relay", "config"))
      refute_path_exists(File.join(example_dir, "generated", "endpoint", "config"))
      assert_equal(
        "RUNEWARP_IMAGE=runewarp/runewarp:local\nENDPOINT_IDENTITY=#{ENDPOINT_IDENTITY}\n",
        File.read(File.join(example_dir, ".env"), encoding: "utf-8")
      )
      %w[relay endpoint].each do |role|
        state_dir = File.join(example_dir, "generated", role, "state")
        assert(File.directory?(state_dir), state_dir)
        assert_equal(0o777, File.stat(state_dir).mode & 0o777)
      end
      refute_path_exists(File.join(example_dir, "generated", "relay", "source-data"))
      refute_path_exists(File.join(example_dir, "generated", "endpoint", "source-data"))
    end
  end

  def test_prepare_uses_workflow_provided_build_cache_flags
    Dir.mktmpdir do |temp_dir|
      example_dir = File.join(temp_dir, "example")
      bin_dir = File.join(temp_dir, "bin")
      commands_file = File.join(temp_dir, "docker-commands.txt")
      FileUtils.mkdir_p(bin_dir)
      write_example_fixture(example_dir)
      write_docker_stub(bin_dir, example_dir, commands_file: commands_file)

      with_path(bin_dir) do
        ENV["TEST_EXAMPLE_DIR"] = example_dir
        ENV["RUNEWARP_DOCKER_BUILD_FLAGS"] = "--cache-from type=gha,scope=ci-docker --cache-to type=gha,scope=ci-docker,mode=max"
        Runewarp::DockerExample.prepare(example_dir: example_dir, repo_root: REPO_ROOT, reset_requested: false)
      ensure
        ENV.delete("RUNEWARP_DOCKER_BUILD_FLAGS")
        ENV.delete("TEST_EXAMPLE_DIR")
      end

      assert_includes(
        File.read(commands_file, encoding: "utf-8"),
        "buildx build --load --cache-from type=gha,scope=ci-docker --cache-to type=gha,scope=ci-docker,mode=max"
      )
    end
  end

  def test_prepare_can_stage_a_published_image_without_building_local_image
    Dir.mktmpdir do |temp_dir|
      example_dir = File.join(temp_dir, "example")
      bin_dir = File.join(temp_dir, "bin")
      commands_file = File.join(temp_dir, "docker-commands.txt")
      FileUtils.mkdir_p(bin_dir)
      write_example_fixture(example_dir)
      write_docker_stub(bin_dir, example_dir, commands_file: commands_file)

      with_path(bin_dir) do
        ENV["TEST_EXAMPLE_DIR"] = example_dir
        Runewarp::DockerExample.prepare(
          example_dir: example_dir,
          repo_root: REPO_ROOT,
          reset_requested: false,
          image_ref: "docker.io/runewarp/runewarp:1234567890ab"
        )
      ensure
        ENV.delete("TEST_EXAMPLE_DIR")
      end

      commands = File.read(commands_file, encoding: "utf-8")
      refute_includes(commands, "buildx build")
      assert_includes(commands, "create --env XDG_DATA_HOME=/tmp/runewarp-data docker.io/runewarp/runewarp:1234567890ab relay cert --hostname tunnel.example.test\n")
      assert_includes(commands, "create --env XDG_DATA_HOME=/tmp/runewarp-data docker.io/runewarp/runewarp:1234567890ab identity init\n")
      assert_equal(
        "RUNEWARP_IMAGE=docker.io/runewarp/runewarp:1234567890ab\nENDPOINT_IDENTITY=#{ENDPOINT_IDENTITY}\n",
        File.read(File.join(example_dir, ".env"), encoding: "utf-8")
      )
    end
  end
end
