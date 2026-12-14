# frozen_string_literal: true

require "fileutils"
require "open3"
require "openssl"

module Runewarp
  module DockerExample
    module_function

    def prepare(example_dir:, repo_root:, reset_requested:, image_ref: nil)
      generated_dir = File.join(example_dir, "generated")
      paths = layout(example_dir)
      effective_image_ref = image_ref || IMAGE_TAG

      Core.require_command("docker")
      reset_generated_state(example_dir, generated_dir) if reset_requested

      Core.section("Preparing Docker example state")
      prepare_directories(paths)
      assert_complete_or_empty("relay certificate material", paths[:relay_runtime_dir], RELAY_RUNTIME_FILES)
      assert_complete_or_empty("endpoint identity material", paths[:endpoint_runtime_dir], ENDPOINT_RUNTIME_FILES)
      build_image(repo_root, IMAGE_TAG) if image_ref.nil?
      prepare_relay_certificate_material(example_dir, paths, effective_image_ref)
      prepare_endpoint_identity_material(example_dir, paths, effective_image_ref)
      stage_endpoint_trust(paths)
      write_compose_env(example_dir, effective_image_ref, paths)

      Core.success("Docker example is ready")
      Core.note("Generated state: #{generated_dir}")
      Core.note("Runtime material: generated/relay/data and generated/endpoint/data")
      Core.note("State: generated/relay/state and generated/endpoint/state")
    end

    def smoke(example_dir:, repo_root:, image_ref: nil)
      generated_dir = File.join(example_dir, "generated")
      compose_file = File.join(example_dir, "docker-compose.yml")
      caddy_root_ca = File.join(generated_dir, "caddy", "root.crt")
      caddy_container_root_ca = "/data/caddy/pki/authorities/local/root.crt"
      stack_started = false

      Core.require_command("docker")
      Core.require_command("curl")
      require_compose!(compose_file)

      begin
        reset_stack(compose_file)
        prepare(example_dir: example_dir, repo_root: repo_root, reset_requested: true, image_ref: image_ref)

        Core.section("Starting Docker example stack")
        Shell.run!("docker", "compose", "-f", compose_file, "up", "-d", out: File::NULL)
        stack_started = true

        wait_for_caddy_root_ca(compose_file, caddy_container_root_ca, caddy_root_ca, 30, 1)
        assert_hostname_response(compose_file, caddy_root_ca, "app.example.test", "app.example.test via runewarp")
        assert_hostname_response(compose_file, caddy_root_ca, "api.example.test", "api.example.test via runewarp")
        assert_reloads_on_sighup(compose_file, "relay")
        assert_reloads_on_sighup(compose_file, "endpoint")
        assert_hostname_response(compose_file, caddy_root_ca, "app.example.test", "app.example.test via runewarp")
      ensure
        if stack_started
          Core.section("Stopping Docker example stack")
          stop_stack(compose_file)
          Core.note("Docker example stack is down")
        end
      end

      Core.success("Smoke test passed")
      Core.note("Both public hostnames responded over TLS")
    end

    IMAGE_TAG = "runewarp/runewarp:local"
    CONTAINER_XDG_DATA_HOME = "/tmp/runewarp-data"
    RELAY_RUNTIME_FILES = [
      "relay.crt",
      "relay.key"
    ].freeze
    ENDPOINT_IDENTITY_KEY_FILE = "identity.key"
    ENDPOINT_RUNTIME_FILES = [ENDPOINT_IDENTITY_KEY_FILE].freeze

    def layout(example_dir)
      generated_dir = File.join(example_dir, "generated")
      relay_service_dir = File.join(generated_dir, "relay")
      endpoint_service_dir = File.join(generated_dir, "endpoint")
      caddy_service_dir = File.join(generated_dir, "caddy")

      {
        generated_dir: generated_dir,
        relay_runtime_dir: File.join(relay_service_dir, "data", "runewarp"),
        relay_state_dir: File.join(relay_service_dir, "state"),
        endpoint_runtime_dir: File.join(endpoint_service_dir, "data", "runewarp"),
        endpoint_trust_path: File.join(endpoint_service_dir, "data", "runewarp", "relay.crt"),
        endpoint_state_dir: File.join(endpoint_service_dir, "state"),
        caddy_data_dir: File.join(caddy_service_dir, "data"),
        caddy_config_dir: File.join(caddy_service_dir, "config")
      }
    end

    def build_image(repo_root, image_tag)
      Core.section("Building local Runewarp image")
      Shell.run!(*DockerBuild.command(repo_root: repo_root, image_tag: image_tag))
    end

    def prepare_directories(paths)
      [
        paths[:relay_runtime_dir],
        paths[:endpoint_runtime_dir],
        File.dirname(paths[:endpoint_trust_path]),
        paths[:caddy_data_dir],
        paths[:caddy_config_dir]
      ].each { |path| FileUtils.mkdir_p(path) }
      # The distroless `nonroot` user owns no host directory, so the persistent state mounts, and
      # the data directory where the Relay creates its transport key file, must be writable by any
      # user.
      [paths[:relay_runtime_dir], paths[:relay_state_dir], paths[:endpoint_state_dir]].each do |path|
        FileUtils.mkdir_p(path)
        File.chmod(0o777, path)
      end
    end

    def reset_generated_state(example_dir, generated_dir)
      Core.section("Resetting generated Docker example state")
      Core.note("Removing generated state")
      FileUtils.rm_rf(generated_dir)
      FileUtils.rm_f(File.join(example_dir, ".env"))
    end

    def assert_complete_or_empty(label, base_dir, relative_paths)
      return if relative_paths.all? { |relative_path| File.file?(File.join(base_dir, relative_path)) }
      return unless relative_paths.any? { |relative_path| File.exist?(File.join(base_dir, relative_path)) }

      Core.die("found incomplete #{label} in #{base_dir}; rerun ./scripts/docker-example prepare --reset to rebuild it cleanly")
    end

    def run_runewarp_in_temp_container(image_tag, *arguments)
      container_id = Shell.capture!(
        "docker",
        "create",
        "--env",
        "XDG_DATA_HOME=#{CONTAINER_XDG_DATA_HOME}",
        image_tag,
        *arguments
      ).strip

      begin
        Shell.run!("docker", "start", "-a", container_id)
        yield container_id
      ensure
        system("docker", "rm", "--force", container_id, out: File::NULL, err: File::NULL, exception: false)
      end
    end

    def install_container_files(container_id, container_root, destination_dir, relative_paths)
      relative_paths.each do |relative_path|
        destination_path = File.join(destination_dir, relative_path)
        FileUtils.mkdir_p(File.dirname(destination_path))
        Shell.run!("docker", "cp", "#{container_id}:#{container_root}/#{relative_path}", destination_path)
        File.chmod(0o444, destination_path)
      end
    end

    def prepare_relay_certificate_material(example_dir, paths, image_tag)
      Core.section("Preparing relay certificate material")
      if RELAY_RUNTIME_FILES.all? { |relative_path| File.file?(File.join(paths[:relay_runtime_dir], relative_path)) }
        Core.note("Reusing existing relay certificate material")
        return
      end

      Core.note("Generating self-signed certificate for tunnel.example.test")
      run_runewarp_in_temp_container(image_tag, "relay", "cert", "--hostname", "tunnel.example.test") do |container_id|
        install_container_files(
          container_id,
          "#{CONTAINER_XDG_DATA_HOME}/runewarp",
          paths[:relay_runtime_dir],
          RELAY_RUNTIME_FILES
        )
      end
    end

    def prepare_endpoint_identity_material(example_dir, paths, image_tag)
      Core.section("Preparing endpoint identity material")
      if ENDPOINT_RUNTIME_FILES.all? { |relative_path| File.file?(File.join(paths[:endpoint_runtime_dir], relative_path)) }
        Core.note("Reusing existing endpoint identity material")
        return
      end

      Core.note("Generating endpoint identity material")
      run_runewarp_in_temp_container(image_tag, "identity", "init") do |container_id|
        install_container_files(
          container_id,
          "#{CONTAINER_XDG_DATA_HOME}/runewarp",
          paths[:endpoint_runtime_dir],
          ENDPOINT_RUNTIME_FILES
        )
      end
    end

    def stage_endpoint_trust(paths)
      Core.section("Staging Endpoint trust")
      Core.install_readonly_copy(File.join(paths[:relay_runtime_dir], "relay.crt"), paths[:endpoint_trust_path])
    end

    # The `rw1` identity text of the key, the same value `runewarp identity show` prints.
    def endpoint_identity_fingerprint(key_path)
      IdentityText.from_spki(OpenSSL::PKey.read(File.read(key_path)).public_to_der)
    end

    # Compose reads `.env` to interpolate the image and the Relay's RUNEWARP_RELAY_TUNNELS item.
    def write_compose_env(example_dir, image_ref, paths)
      endpoint_identity = endpoint_identity_fingerprint(File.join(paths[:endpoint_runtime_dir], ENDPOINT_IDENTITY_KEY_FILE))
      File.write(
        File.join(example_dir, ".env"),
        "RUNEWARP_IMAGE=#{image_ref}\nENDPOINT_IDENTITY=#{endpoint_identity}\n",
        encoding: "utf-8"
      )
    end

    def require_compose!(compose_file)
      return if Shell.successful?("docker", "compose", "version")

      Core.die("docker compose is required")
    end

    def stop_stack(compose_file)
      system("docker", "compose", "-f", compose_file, "down", "--volumes", "--remove-orphans", "--timeout", "1", out: File::NULL, err: File::NULL, exception: false)
    end

    def reset_stack(compose_file)
      Core.section("Resetting Docker example stack")
      stop_stack(compose_file)
    end

    def wait_for_caddy_root_ca(compose_file, container_path, host_path, attempts, delay_seconds)
      Core.section("Waiting for Caddy root CA")

      attempts.times do |index|
        if Shell.successful?("docker", "compose", "-f", compose_file, "exec", "-T", "caddy", "sh", "-c", "test -f '#{container_path}'")
          content = Shell.capture!("docker", "compose", "-f", compose_file, "exec", "-T", "caddy", "sh", "-c", "cat '#{container_path}'")
          File.write(host_path, content, encoding: "utf-8")
          Core.note("Copied root CA to #{host_path}")
          return
        end

        next if index + 1 >= attempts

        Core.note("Root CA not ready yet; retrying (#{index + 1}/#{attempts})")
        sleep(delay_seconds)
      end

      Core.warn("Timed out waiting for the Caddy root CA; dumping caddy logs")
      system("docker", "compose", "-f", compose_file, "logs", "--no-color", "caddy", exception: false)
      Core.die("timed out waiting for #{container_path} in the caddy container")
    end

    # The image runs runewarp as PID 1, which gets only signals it handles: a logged reload
    # proves SIGHUP reaches the role's reload handler. The stack has no config file to edit,
    # so the reload is unchanged. `role` is the compose service: relay or endpoint.
    def assert_reloads_on_sighup(compose_file, role)
      name = role.capitalize
      Core.section("Reloading the #{name} with SIGHUP")
      Shell.run!("docker", "compose", "-f", compose_file, "kill", "--signal", "HUP", role, out: File::NULL)

      30.times do |index|
        logs = Shell.capture!("docker", "compose", "-f", compose_file, "logs", "--no-color", role, allow_failure: true)
        if logs.include?("#{role} config reload: outcome=unchanged")
          Core.note("The #{name} logged an unchanged reload")
          return
        end

        sleep(1) unless index + 1 >= 30
      end

      system("docker", "compose", "-f", compose_file, "logs", "--no-color", role, exception: false)
      Core.die("the #{name} never logged a config reload after SIGHUP")
    end

    def assert_hostname_response(compose_file, caddy_root_ca, hostname, expected_body)
      Core.section("Verifying #{hostname}")

      30.times do |index|
        stdout, stderr, status = Open3.capture3(
          "curl",
          "--silent",
          "--show-error",
          "--fail",
          "--cacert",
          caddy_root_ca,
          "--resolve",
          "#{hostname}:8443:127.0.0.1",
          "https://#{hostname}:8443/"
        )

        if status.success?
          response = stdout.chomp
          if response == expected_body
            Core.note("Received the expected response")
            return
          end
          Core.die("expected #{hostname} to return '#{expected_body}', got '#{response}'")
        end

        next if index + 1 >= 30

        Core.note("Request failed; retrying (#{index + 1}/30): #{stderr.strip}")
        sleep(2)
      end

      Core.warn("Timed out waiting for #{hostname}; dumping docker compose logs")
      system("docker", "compose", "-f", compose_file, "logs", "--no-color", "caddy", "relay", "endpoint", exception: false)
      Core.die("timed out waiting for #{hostname} to respond over TLS")
    end
  end
end
