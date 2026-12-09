# frozen_string_literal: true

module Runewarp
  # Live Tunnel test of one static musl release binary in a clean Alpine container: generate an
  # Endpoint identity and a self-signed Relay certificate with the binary itself, run a Relay
  # and an Endpoint that find each other by hostname through musl's resolver, and proxy a
  # request to a local TLS backend over the Tunnel.
  #
  # Docker only sees files through `docker cp`, never a bind mount, so it also works against
  # a remote Docker host.
  module TunnelSmoke
    module_function

    IMAGE = "alpine:3.23"
    TIMEOUT_SECONDS = 300

    def run!(target:, binary:, image: IMAGE)
      Core.section("Running a Tunnel with the #{target} binary")
      spec = ReleaseArchives::TARGET_SPECS.fetch(target) { Core.die("unknown release target #{target}") }
      Core.die("#{target}: the Tunnel smoke runs static musl targets only") unless spec[:libc] == :musl_static

      name = "runewarp-tunnel-smoke-#{Process.pid}-#{target}"
      Shell.capture!("docker", "run", "--detach", "--name", name, "--platform", spec.fetch(:docker_platform), image, "sleep", TIMEOUT_SECONDS.to_s)
      begin
        Shell.capture!("docker", "exec", name, "mkdir", "-p", "/opt/runewarp")
        Shell.capture!("docker", "cp", binary, "#{name}:/opt/runewarp/runewarp")
        Core.with_temp_dir("tunnel-smoke") do |scratch|
          script_path = File.join(scratch, "tunnel-smoke.sh")
          File.write(script_path, shell_script)
          Shell.capture!("docker", "cp", script_path, "#{name}:/opt/runewarp/tunnel-smoke.sh")
        end
        output = Shell.capture!("docker", "exec", name, "sh", "-c", "sh -eu /opt/runewarp/tunnel-smoke.sh 2>&1", allow_failure: true)
        $stderr.write(output.gsub(/^/, "    "))
        status = Shell.capture!("docker", "exec", name, "cat", "/opt/runewarp/result", allow_failure: true).strip
        Core.die("#{image}: the Tunnel smoke failed (see the output above)") unless status == "passed"
      ensure
        Shell.capture!("docker", "rm", "--force", name, allow_failure: true)
      end
      Core.success("#{target} carries a Tunnel between a Relay and an Endpoint on #{image}")
    end

    # The in-container test. It writes "passed" to /opt/runewarp/result only at the very end,
    # so any failed step fails the run. The Endpoint dials relay.test and curl asks for app.test,
    # both through /etc/hosts, so hostname resolution goes through the binary's own libc.
    def shell_script
      <<~SH
        set -eu
        step() { printf '==> %s\\n' "$*"; }
        fail() {
          printf 'error: %s\\n' "$*"
          for log in relay endpoint; do printf -- '--- %s log\\n' "$log"; tail -n 40 "/opt/runewarp/$log.log" || true; done
          exit 1
        }
        cd /opt/runewarp
        chmod 0755 runewarp

        step "Installing curl and openssl for the backend and the Visitor"
        apk add --no-cache curl openssl >/dev/null

        step "Provisioning keys and config"
        printf '127.0.0.1 relay.test app.test\\n' >> /etc/hosts
        ./runewarp identity init --identity-key identity.key
        rwid="$(./runewarp identity show --identity-key identity.key)"
        ./runewarp relay cert --hostname relay.test --cert-file relay.crt --key-file relay.key
        cat > relay.toml <<TOML
        hostname = "relay.test"
        cert-file = "/opt/runewarp/relay.crt"
        key-file = "/opt/runewarp/relay.key"
        visitor-listeners = ["127.0.0.1:443"]
        tunnel-listeners = ["127.0.0.1:443"]

        [[tunnel]]
        hostnames = ["app.test"]
        authorized-identities = ["$rwid"]
        TOML
        cat > config.toml <<TOML
        relays = ["relay.test"]
        ca-file = "/opt/runewarp/relay.crt"
        identity-key = "/opt/runewarp/identity.key"

        [[service]]
        hostnames = ["app.test"]
        backend = "tls://127.0.0.1:8443"
        TOML

        step "Starting a local TLS backend, the Relay and the Endpoint"
        openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj /CN=app.test -days 1 \\
          -keyout backend.key -out backend.crt 2>/dev/null
        openssl s_server -quiet -accept 127.0.0.1:8443 -cert backend.crt -key backend.key -www >/dev/null 2>&1 &
        XDG_STATE_HOME=/opt/runewarp/relay-state ./runewarp relay -c relay.toml > relay.log 2>&1 &
        XDG_STATE_HOME=/opt/runewarp/endpoint-state ./runewarp run -c config.toml > endpoint.log 2>&1 &

        step "Proxying a request by hostname over the Tunnel"
        i=0
        until curl -fsS -k --max-time 5 https://app.test/ 2>/dev/null | grep -q 's_server'; do
          i=$((i + 1))
          [ "$i" -lt 30 ] || fail "no proxied response from https://app.test/ over the Tunnel"
          sleep 1
        done
        grep -q "endpoint-identity=$rwid" relay.log || fail "the Relay never admitted the Endpoint identity"
        printf 'passed\\n' > /opt/runewarp/result
      SH
    end
  end
end
