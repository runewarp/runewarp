# frozen_string_literal: true

require "fileutils"
require "open3"

module Runewarp
  # Live test of the packaged systemd units under a real systemd manager in a privileged
  # container: install a package, provision keys and config the way the service-manager
  # guide documents, run a self-signed Relay and an Endpoint, proxy a request over the
  # Tunnel by hostname, check credentials, reload both roles, restart, stop and remove.
  #
  # Docker only sees files through `docker cp`, never a bind mount, so it also works
  # against a remote Docker host.
  module SystemdSmoke
    module_function

    # The compatibility floor and a current distro, one per package format.
    IMAGES = %w[debian:11 fedora:latest].freeze
    IMAGE_TIMEOUT_SECONDS = 600
    BOOT_TIMEOUT_SECONDS = 90

    # How each base image gains systemd, curl and openssl, and where its systemd lives.
    # Debian 11 is past LTS: when its security pool is gone from deb.debian.org, apt moves to
    # archive.debian.org, first for security and then for everything.
    IMAGE_RECIPES = {
      "debian" => {
        format: :deb,
        init: "/lib/systemd/systemd",
        setup: <<~'SH'.strip
          export DEBIAN_FRONTEND=noninteractive; \
          fetch() { apt-get update -qq && apt-get install -y -qq --no-install-recommends systemd systemd-sysv curl openssl ca-certificates >/dev/null; }; \
          fetch || { sed -i 's|http://deb.debian.org/debian-security|http://archive.debian.org/debian-security|' /etc/apt/sources.list && fetch; } \
            || { sed -i 's|http://deb.debian.org/debian|http://archive.debian.org/debian|' /etc/apt/sources.list && fetch; }; \
          rm -rf /var/lib/apt/lists/*
        SH
      },
      "fedora" => {
        format: :rpm,
        init: "/usr/lib/systemd/systemd",
        setup: "dnf install -y -q systemd curl openssl >/dev/null && dnf clean all >/dev/null"
      }
    }.freeze

    def run!(dir:, repo_root:, target:, version:, images: IMAGES, platform: nil)
      Core.section("Live-testing #{target} systemd units")
      Core.die("unknown Linux package target #{target}") unless ReleaseArchives::PACKAGE_TARGETS.key?(target)
      contract = ReleaseContract.for_source(repo_root)
      unless contract.systemd_units?
        Core.skipped("the release source ships no systemd units, so there is nothing to run")
        return
      end

      images.each do |image|
        recipe = recipe_for(image)
        package = recipe[:format] == :deb ? ReleaseArchives.deb_name(version, target) : ReleaseArchives.rpm_name(version, target)
        path = File.join(dir, package)
        Core.die("package #{path} is missing") unless File.file?(path)

        run_image!(image: image, recipe: recipe, package_path: path, platform: platform)
        Core.note("#{image}: #{package} units start, proxy over the Tunnel, reload, restart, stop and uninstall")
      end
      Core.success("#{target} systemd units pass the live test in #{images.length} distro images")
    end

    def recipe_for(image)
      family = image.split(%r{[:/]}).first
      IMAGE_RECIPES.fetch(family) { Core.die("no systemd image recipe for #{image}") }
    end

    def dockerfile(image, recipe)
      <<~DOCKERFILE
        FROM #{image}
        ENV container=docker
        RUN #{recipe.fetch(:setup)}
        STOPSIGNAL SIGRTMIN+3
        CMD ["/bin/sh", "-c", "mount --make-rshared / && exec #{recipe.fetch(:init)}"]
      DOCKERFILE
    end

    # Docker leaves / private, but systemd credentials (LoadCredential=) need shared mount
    # propagation, which a real host's systemd sets up at boot; hence the CMD wrapper above.
    def run_image!(image:, recipe:, package_path:, platform:)
      tag = "runewarp-systemd-smoke:#{image.tr(':/', '--')}"
      platform_args = platform.to_s.empty? ? [] : ["--platform", platform]
      Shell.capture!("docker", "build", *platform_args, "--quiet", "--tag", tag, "-", stdin_data: dockerfile(image, recipe))

      name = "runewarp-systemd-smoke-#{Process.pid}-#{image.tr(':/.', '---')}"
      Shell.capture!("docker", "run", "--detach", "--name", name, "--privileged", "--cgroupns=private", *platform_args, tag)
      begin
        wait_for_boot!(image, name)
        Shell.capture!("docker", "exec", name, "mkdir", "-p", "/opt/runewarp")
        Shell.capture!("docker", "cp", package_path, "#{name}:/opt/runewarp/#{File.basename(package_path)}")
        Core.with_temp_dir("systemd-smoke") do |scratch|
          script_path = File.join(scratch, "systemd-smoke.sh")
          File.write(script_path, shell_script(recipe[:format], File.basename(package_path)))
          Shell.capture!("docker", "cp", script_path, "#{name}:/opt/runewarp/systemd-smoke.sh")
        end
        output = Shell.capture!("docker", "exec", name, "timeout", IMAGE_TIMEOUT_SECONDS.to_s, "sh", "-c", "sh -eu /opt/runewarp/systemd-smoke.sh 2>&1", allow_failure: true)
        $stderr.write(output.gsub(/^/, "    "))
        status = Shell.capture!("docker", "exec", name, "cat", "/opt/runewarp/result", allow_failure: true).strip
        Core.die("#{image}: live systemd test failed (see the output above)") unless status == "passed"
      ensure
        Shell.capture!("docker", "rm", "--force", name, allow_failure: true)
      end
    end

    # `is-system-running --wait` exits nonzero for "degraded", which containers often are
    # (no getty), so only the reported state matters. Right after `docker run` systemd may not
    # have its bus yet and answers nothing, so ask again until the deadline. A container that
    # never boots fails with its status and the end of its console log.
    # RUNEWARP_SYSTEMD_BOOT_TIMEOUT shortens the deadline in tests.
    def wait_for_boot!(image, name)
      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + Integer(ENV.fetch("RUNEWARP_SYSTEMD_BOOT_TIMEOUT", BOOT_TIMEOUT_SECONDS.to_s), 10)
      state = ""
      loop do
        state = Shell.capture!("docker", "exec", name, "timeout", "10", "systemctl", "is-system-running", "--wait", allow_failure: true).strip
        return if %w[running degraded].include?(state)
        break if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline

        sleep 1
      end

      status = Shell.capture!("docker", "inspect", "--format", "{{.State.Status}} {{.State.ExitCode}}", name, allow_failure: true).strip
      log, = Open3.capture2e("docker", "logs", "--tail", "50", name)
      $stderr.write(log.gsub(/^/, "    "))
      Core.die("#{image}: systemd did not finish booting (state #{state.inspect}, container #{status})")
    end

    # The in-container test. It writes "passed" to /opt/runewarp/result only at the very end,
    # so any failed step, including a killed or timed-out run, fails the image.
    def shell_script(format, package)
      install, remove = if format == :deb
        ["DEBIAN_FRONTEND=noninteractive apt-get install -y -qq /opt/runewarp/#{package} >/dev/null",
         "DEBIAN_FRONTEND=noninteractive apt-get remove -y -qq runewarp >/dev/null"]
      else
        ["dnf install -y -q --disablerepo='*' /opt/runewarp/#{package} >/dev/null",
         "dnf remove -y -q runewarp >/dev/null"]
      end
      units = ReleaseContract::SYSTEMD_UNITS.join(" ")
      unit_dir = ReleaseContract::SYSTEMD_UNIT_DIR

      <<~SH
        set -eu
        units="#{units}"
        step() { printf '==> %s\\n' "$*"; }
        fail() {
          printf 'error: %s\\n' "$*"
          journalctl --no-pager -n 60 -u runewarp-relay.service -u runewarp-endpoint.service || true
          exit 1
        }
        main_pid() { systemctl show -p MainPID --value "$1"; }
        proxy() {
          host="${1:-app.test}"
          i=0
          until curl -fsS -k --max-time 5 "https://$host/" 2>/dev/null | grep -q 's_server'; do
            i=$((i + 1))
            [ "$i" -lt 30 ] || fail "no proxied response from https://$host/ over the Tunnel"
            sleep 1
          done
        }
        # Wait until a reload of runewarp-$1 logs an applied outcome.
        reload_applied() {
          i=0
          until journalctl --no-pager -u "runewarp-$1.service" | grep -q "$1 config reload: outcome=applied"; do
            i=$((i + 1))
            [ "$i" -lt 30 ] || fail "runewarp-$1 never applied the reloaded config"
            sleep 1
          done
        }

        step "Installing #{package}"
        #{install}
        for unit in $units; do
          test "$(systemctl is-enabled "$unit" 2>/dev/null || true)" = disabled || fail "$unit is not installed disabled"
          test "$(systemctl is-active "$unit" 2>/dev/null || true)" = inactive || fail "$unit started on install"
        done
        systemd-analyze verify #{unit_dir}/runewarp-endpoint.service #{unit_dir}/runewarp-relay.service \\
          || fail "systemd-analyze verify rejected the units"

        step "Provisioning keys and config as documented"
        printf '127.0.0.1 relay.test app.test reload.test\\n' >> /etc/hosts
        install -d -m 0755 /etc/runewarp
        runewarp identity init --identity-key /etc/runewarp/identity.key
        endpoint_identity="$(runewarp identity show --identity-key /etc/runewarp/identity.key)"
        runewarp relay cert --hostname relay.test --cert-file /etc/runewarp/relay.crt --key-file /etc/runewarp/relay.key
        cat > /etc/runewarp/relay.toml <<TOML
        hostname = "relay.test"
        cert-file = "/etc/runewarp/relay.crt"
        key-file = "/run/credentials/runewarp-relay.service/relay.key"
        visitor-listeners = ["127.0.0.1:443"]
        tunnel-listeners = ["127.0.0.1:443"]

        [[tunnel]]
        visitor-hostnames = ["app.test"]
        allow-hosts = ["$endpoint_identity"]
        TOML
        mkdir -p /etc/systemd/system/runewarp-relay.service.d
        printf '[Service]\\nLoadCredential=relay.key:/etc/runewarp/relay.key\\n' > /etc/systemd/system/runewarp-relay.service.d/credentials.conf
        cat > /etc/runewarp/config.toml <<TOML
        relays = ["relay.test"]
        ca-file = "/etc/runewarp/relay.crt"
        identity-key = "/run/credentials/runewarp-endpoint.service/identity.key"

        [[service]]
        name = "smoke"
        visitor-hostnames = ["app.test"]
        backend = "tcp://127.0.0.1:8443"
        TOML

        step "Starting a local TLS backend"
        openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj /CN=app.test -days 1 \\
          -keyout /root/backend.key -out /root/backend.crt 2>/dev/null
        systemd-run --unit=runewarp-smoke-backend openssl s_server -quiet -accept 127.0.0.1:8443 -cert /root/backend.crt -key /root/backend.key -www

        step "Enabling and starting the Relay and the Endpoint"
        systemctl daemon-reload
        systemctl enable --now runewarp-relay.service
        systemctl enable --now runewarp-endpoint.service
        proxy

        step "Checking credentials, users and state directories"
        for role in relay endpoint; do
          pid="$(main_pid "runewarp-$role.service")"
          test "$pid" -gt 0 || fail "runewarp-$role has no main process"
          test "$(stat -c %u "/proc/$pid")" -ne 0 || fail "runewarp-$role runs as root"
          tr '\\0' '\\n' < "/proc/$pid/environ" | grep -qx "XDG_STATE_HOME=/var/lib/runewarp-$role" \\
            || fail "runewarp-$role does not keep state in /var/lib/runewarp-$role"
          test "$(stat -L -c %a "/var/lib/runewarp-$role")" = 700 || fail "/var/lib/runewarp-$role is not mode 0700"
        done
        cmp -s /run/credentials/runewarp-endpoint.service/identity.key /etc/runewarp/identity.key \\
          || fail "the Endpoint identity credential differs from /etc/runewarp/identity.key"
        cmp -s /run/credentials/runewarp-relay.service/relay.key /etc/runewarp/relay.key \\
          || fail "the Relay key credential differs from /etc/runewarp/relay.key"
        journalctl --no-pager -u runewarp-relay.service | grep -q "endpoint-identity=$endpoint_identity" \\
          || fail "the Relay never accepted the Endpoint identity from its credential"

        # Units from before live reload have no ExecReload.
        if grep -q '^ExecReload=' #{unit_dir}/runewarp-relay.service; then
          step "Reloading the Relay in place"
          relay_pid="$(main_pid runewarp-relay.service)"
          sed -i 's/"app.test"]/"app.test", "reload.test"]/' /etc/runewarp/relay.toml
          systemctl reload runewarp-relay.service
          reload_applied relay
          test "$(main_pid runewarp-relay.service)" = "$relay_pid" || fail "systemctl reload restarted the Relay"
          proxy
        fi
        if grep -q '^ExecReload=' #{unit_dir}/runewarp-endpoint.service; then
          step "Reloading the Endpoint in place"
          endpoint_pid="$(main_pid runewarp-endpoint.service)"
          sed -i 's/\\["app.test"\\]/["app.test", "reload.test"]/' /etc/runewarp/config.toml
          systemctl reload runewarp-endpoint.service
          reload_applied endpoint
          test "$(main_pid runewarp-endpoint.service)" = "$endpoint_pid" || fail "systemctl reload restarted the Endpoint"
          proxy reload.test
        fi

        step "Restarting and reusing state directories"
        for role in relay endpoint; do
          printf 'kept\\n' > "/var/lib/runewarp-$role/smoke-marker"
          stat -L -c %i "/var/lib/runewarp-$role" > "/opt/runewarp/$role.inode"
          main_pid "runewarp-$role.service" > "/opt/runewarp/$role.pid"
        done
        systemctl restart runewarp-relay.service runewarp-endpoint.service
        proxy
        for role in relay endpoint; do
          test "$(stat -L -c %i "/var/lib/runewarp-$role")" = "$(cat "/opt/runewarp/$role.inode")" \\
            || fail "runewarp-$role got a new state directory"
          test -f "/var/lib/runewarp-$role/smoke-marker" || fail "runewarp-$role lost its state on restart"
          test "$(main_pid "runewarp-$role.service")" != "$(cat "/opt/runewarp/$role.pid")" || fail "runewarp-$role did not restart"
        done

        if runewarp run --help 2>&1 | grep -q -- '--installation-binding'; then
          step "Exercising enrolled Endpoint credentials and offline boot waiting"
          printf '127.0.0.1 control.example.test\\n' >> /etc/hosts
          cat > /etc/runewarp/binding.json <<JSON
        {"version":1,"origin":"cloud.example.test:18443","issuer":"https://cloud.example.test:18443","control":"control.example.test:18443","installation_id":"inst_smoke_01","endpoint_identity":"$endpoint_identity"}
        JSON
          chmod 0600 /etc/runewarp/binding.json
          mkdir -p /etc/systemd/system/runewarp-endpoint.service.d
          cat > /etc/systemd/system/runewarp-endpoint.service.d/binding.conf <<'CONF'
        [Service]
        LoadCredential=binding.json:/etc/runewarp/binding.json
        RuntimeDirectory=runewarp-endpoint
        RuntimeDirectoryMode=0700
        ExecStart=
        ExecStart=/bin/sh -ec '/usr/bin/install -m 0400 /run/credentials/runewarp-endpoint.service/binding.json /run/runewarp-endpoint/binding.json && exec /usr/bin/runewarp run -c /etc/runewarp/config.toml'
        CONF
          cat > /etc/runewarp/config.toml <<TOML
        identity-key = "/run/credentials/runewarp-endpoint.service/identity.key"
        installation-binding = "/run/runewarp-endpoint/binding.json"
        TOML
          prev_inv="$(systemctl show -p InvocationID --value runewarp-endpoint.service)"
          systemctl daemon-reload
          systemctl restart runewarp-endpoint.service || fail "enrolled runewarp-endpoint failed to restart"
          enrolled_inv="$(systemctl show -p InvocationID --value runewarp-endpoint.service)"
          test -n "$enrolled_inv" && test "$enrolled_inv" != "$prev_inv" \\
            || fail "enrolled restart did not start a new systemd invocation"
          i=0
          until journalctl --no-pager -u runewarp-endpoint.service "_SYSTEMD_INVOCATION_ID=$enrolled_inv" | grep -q "managed session reconnecting: role=endpoint"; do
            i=$((i + 1))
            [ "$i" -lt 30 ] || fail "enrolled runewarp-endpoint did not enter offline waiting with backoff"
            sleep 1
          done
          journalctl --no-pager -u runewarp-endpoint.service "_SYSTEMD_INVOCATION_ID=$enrolled_inv" | grep -q "managed session waiting: role=endpoint" \\
            || fail "enrolled runewarp-endpoint did not log managed session waiting"
          cmp -s /run/credentials/runewarp-endpoint.service/binding.json /etc/runewarp/binding.json \\
            || fail "the Endpoint binding credential differs from /etc/runewarp/binding.json"
          cmp -s /run/runewarp-endpoint/binding.json /etc/runewarp/binding.json \\
            || fail "the runtime Endpoint binding copy differs from /etc/runewarp/binding.json"
          test "$(stat -c %a /run/runewarp-endpoint)" = 700 \\
            || fail "the Endpoint runtime directory is not mode 0700"
          test "$(stat -c %a /run/runewarp-endpoint/binding.json)" = 400 \\
            || fail "the runtime Endpoint binding copy is not mode 0400"
          test ! -e /var/lib/runewarp-endpoint/runewarp/installation/binding.json \\
            || fail "enrolled service must not pre-create dynamic-user installation binding state"
          test "$(stat -L -c %i /var/lib/runewarp-endpoint)" = "$(cat /opt/runewarp/endpoint.inode)" \\
            || fail "enrolled restart lost the private state directory inode"
          test -f /var/lib/runewarp-endpoint/smoke-marker || fail "enrolled restart lost state marker"

          # A mismatched identity key must fail closed with the binding-mismatch diagnostic.
          prev_inv="$enrolled_inv"
          mismatch_cursor="$(journalctl --no-pager -u runewarp-endpoint.service -n 1 --show-cursor | sed -n 's/^-- cursor: //p')"
          test -n "$mismatch_cursor" || fail "could not read journal cursor before mismatch restart"
          runewarp identity init --identity-key /etc/runewarp/other.key
          other_identity="$(runewarp identity show --identity-key /etc/runewarp/other.key)"
          cat > /etc/runewarp/binding.json <<JSON
        {"version":1,"origin":"cloud.example.test:18443","issuer":"https://cloud.example.test:18443","control":"control.example.test:18443","installation_id":"inst_smoke_01","endpoint_identity":"$other_identity"}
        JSON
          chmod 0600 /etc/runewarp/binding.json
          systemctl restart runewarp-endpoint.service 2>/dev/null || true
          mismatch_inv=""
          i=0
          while :; do
            cur_inv="$(systemctl show -p InvocationID --value runewarp-endpoint.service)"
            if [ -n "$cur_inv" ] && [ "$cur_inv" != "$prev_inv" ]; then
              mismatch_inv="$cur_inv"
            else
              mismatch_inv="$(journalctl --no-pager -u runewarp-endpoint.service --after-cursor="$mismatch_cursor" -o export | sed -n 's/^_SYSTEMD_INVOCATION_ID=//p' | grep -vx "$prev_inv" | head -n 1 || true)"
            fi
            if [ -n "$mismatch_inv" ] && journalctl --no-pager -u runewarp-endpoint.service "_SYSTEMD_INVOCATION_ID=$mismatch_inv" | grep -q "does not match enrolled installation binding"; then
              break
            fi
            i=$((i + 1))
            [ "$i" -lt 15 ] || fail "mismatched enrolled binding did not log identity mismatch diagnostic"
            sleep 1
          done
          i=0
          until [ "$(systemctl is-active runewarp-endpoint.service 2>/dev/null || true)" != active ]; do
            i=$((i + 1))
            [ "$i" -lt 10 ] || fail "mismatched enrolled binding should not stay active"
            sleep 1
          done

          # Restore the valid binding and confirm fresh waiting/reconnecting from the recovered invocation.
          cat > /etc/runewarp/binding.json <<JSON
        {"version":1,"origin":"cloud.example.test:18443","issuer":"https://cloud.example.test:18443","control":"control.example.test:18443","installation_id":"inst_smoke_01","endpoint_identity":"$endpoint_identity"}
        JSON
          chmod 0600 /etc/runewarp/binding.json
          rm -f /etc/runewarp/other.key
          systemctl reset-failed runewarp-endpoint.service 2>/dev/null || true
          systemctl restart runewarp-endpoint.service || fail "recovered runewarp-endpoint failed to restart"
          recover_inv="$(systemctl show -p InvocationID --value runewarp-endpoint.service)"
          test -n "$recover_inv" && test "$recover_inv" != "$enrolled_inv" && test "$recover_inv" != "$mismatch_inv" \\
            || fail "recovered restart did not start a new systemd invocation"
          i=0
          until journalctl --no-pager -u runewarp-endpoint.service "_SYSTEMD_INVOCATION_ID=$recover_inv" | grep -q "managed session reconnecting: role=endpoint"; do
            i=$((i + 1))
            [ "$i" -lt 30 ] || fail "recovered runewarp-endpoint did not emit fresh reconnecting event"
            sleep 1
          done
          journalctl --no-pager -u runewarp-endpoint.service "_SYSTEMD_INVOCATION_ID=$recover_inv" | grep -q "managed session waiting: role=endpoint" \\
            || fail "recovered runewarp-endpoint did not emit fresh waiting event"
          test "$(systemctl is-active runewarp-endpoint.service 2>/dev/null || true)" = active \\
            || fail "enrolled runewarp-endpoint did not stay active after restoring binding.json"
        fi

        step "Stopping cleanly"
        systemctl stop runewarp-endpoint.service runewarp-relay.service
        for unit in $units; do
          test "$(systemctl show -p Result --value "$unit")" = success || fail "$unit did not stop cleanly"
          test "$(systemctl is-active "$unit" 2>/dev/null || true)" = inactive || fail "$unit is still active"
        done

        step "Disabling and removing the package"
        systemctl disable runewarp-endpoint.service runewarp-relay.service
        #{remove}
        systemctl daemon-reload
        for unit in $units; do
          test ! -e "#{unit_dir}/$unit" || fail "$unit is still installed"
          test -z "$(systemctl list-unit-files --no-legend "$unit")" || fail "systemd still lists $unit"
        done
        printf 'passed\\n' > /opt/runewarp/result
      SH
    end
  end
end
