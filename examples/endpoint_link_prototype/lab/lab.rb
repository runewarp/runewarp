#!/usr/bin/env ruby
# PROTOTYPE (#464) Docker lab harness. Runs against the active Docker context; everything is
# disposable and prefixed elp-.
#
# Topology: every host hangs off one router, which owns each host's emulated access link
# (netem on its egress toward that host) and enforces DF path-MTU limits per leg (nft drops by IP
# length: a black hole, as Quinn ignores ICMP).
#
#   caller 10.64.1.10 (+10.64.4.10 for migration) --c/c2-- router --r-- relay 10.64.2.2
#                                                            \--d-- dest1 10.64.3.2, dest2 10.64.3.3
#
# Paths compared (caller -> dest1 backends):
#   plain-direct   TCP/UDP straight to dest1 (access links c, d)
#   plain-relay    socat on the relay host (c, r, r, d): the same route as the Relay, no QUIC
#   quic-direct    the same Endpoint link code over real UDP to dest1 (c, d)
#   quic-relay     that link over UDP forwarded by socat on the relay host: single-layer forwarding
#   nested         the link through the lab Relay over both Tunnel connections (c, r, r, d)
#
# Usage: lab.rb OUT_DIR up|down|functional|perf|floor|migrate|restart|failover|shrink
require 'open3'
require 'json'
require 'fileutils'

IMG = 'elp464-lab'
NETS = { 'elp-c' => '10.64.1.0/24', 'elp-r' => '10.64.2.0/24', 'elp-d' => '10.64.3.0/24', 'elp-c2' => '10.64.4.0/24' }
OUT = File.expand_path(ARGV.shift || abort('usage: lab.rb OUT_DIR command...'))
FileUtils.mkdir_p(OUT)
RELAY = '10.64.2.2'
DEST1 = '10.64.3.2'
DEST2 = '10.64.3.3'

def sh(*cmd, ok: true, stdin: nil)
  out, st = stdin ? Open3.capture2e(*cmd, stdin_data: stdin) : Open3.capture2e(*cmd)
  raise "#{cmd.join(' ')} failed: #{out}" if ok && !st.success?
  out
end

def dx(c, script, ok: true) = sh('docker', 'exec', "elp-#{c}", 'sh', '-c', script, ok: ok)
def now_ms = (Time.now.to_f * 1000).to_i
def note(msg)
  line = "H #{now_ms} #{msg}"
  puts line
  File.open(File.join(OUT, 'harness.log'), 'a') { |f| f.puts line }
end

def id(name) = dx('relay', "cat /lab/#{name}.id").strip

def down
  %w[caller relay router dest1 dest2].each { |c| sh('docker', 'rm', '-f', "elp-#{c}", ok: false) }
  NETS.each_key { |n| sh('docker', 'network', 'rm', n, ok: false) }
end

NFT = <<~NFT
  table ip lab {
    counter frags {}
    counter nodf_udp {}
    counter drop_c2r {}
    counter drop_r2c {}
    counter drop_r2d {}
    counter drop_d2r {}
    chain labfwd {
      type filter hook forward priority 0; policy accept;
      ip frag-off & 0x3fff != 0 counter name "frags"
      meta l4proto udp ip frag-off & 0x4000 == 0 counter name "nodf_udp"
      jump pathmtu
    }
    chain pathmtu {
    }
  }
NFT

def up
  down
  NETS.each { |n, s| sh('docker', 'network', 'create', '--subnet', s, n) }
  start = lambda do |name, nets|
    (first_net, first_ip), *rest = nets
    sh('docker', 'run', '-d', '--name', "elp-#{name}", '--cap-add', 'NET_ADMIN', '--network', first_net, '--ip', first_ip,
       '--sysctl', 'net.ipv4.ip_forward=1', '--sysctl', 'net.ipv4.conf.all.rp_filter=0',
       '--sysctl', 'net.ipv4.conf.default.rp_filter=0', IMG)
    rest.each { |n, ip| sh('docker', 'network', 'connect', '--ip', ip, n, "elp-#{name}") }
  end
  start.('router', [['elp-c', '10.64.1.254'], ['elp-r', '10.64.2.254'], ['elp-d', '10.64.3.254'], ['elp-c2', '10.64.4.254']])
  start.('caller', [['elp-c', '10.64.1.10']])
  start.('relay', [['elp-r', RELAY]])
  start.('dest1', [['elp-d', DEST1]])
  start.('dest2', [['elp-d', DEST2]])
  dx('caller', 'ip route add 10.64.2.0/24 via 10.64.1.254 && ip route add 10.64.3.0/24 via 10.64.1.254')
  dx('relay', 'ip route add 10.64.1.0/24 via 10.64.2.254 && ip route add 10.64.3.0/24 via 10.64.2.254 && ip route add 10.64.4.0/24 via 10.64.2.254')
  %w[dest1 dest2].each { |d| dx(d, 'ip route add 10.64.1.0/24 via 10.64.3.254 && ip route add 10.64.2.0/24 via 10.64.3.254 && ip route add 10.64.4.0/24 via 10.64.3.254') }
  sh('docker', 'exec', '-i', 'elp-router', 'nft', '-f', '-', stdin: NFT)
  # veth passes UDP GSO batches unsegmented; segment in software so the router sees real packets.
  %w[caller relay router dest1 dest2].each do |c|
    dx(c, "mkdir -p /out; for i in /sys/class/net/eth*; do ethtool -K $(basename $i) tx-udp-segmentation off gro #{c == 'router' ? 'off' : 'on'} >/dev/null 2>&1; done; true")
  end
  %w[dest1 dest2].each do |d|
    dx(d, '/usr/sbin/sshd && (elp backend > /out/backend.log 2>&1 &)')
  end
  dx('caller', "ping -c1 -W2 #{DEST1} >/dev/null && ping -c1 -W2 #{RELAY} >/dev/null")
  note 'lab up'
end

def iface(subnet3)
  dx('router', "ip -o -4 addr show | awk '/10.64.#{subnet3}.254/ {print $2}'").strip
end

# Emulated access links: netem on the router's egress toward each host network.
def netem(spec)
  %w[1 2 3 4].each do |n|
    dev = iface(n)
    dx('router', "tc qdisc del dev #{dev} root 2>/dev/null; true")
    dx('router', "tc qdisc add dev #{dev} root netem #{spec}") if spec
  end
  note "netem #{spec || 'off'}"
end

# Extra shaping on the caller's access link only (both its networks).
def caller_shape(spec)
  %w[1 4].each do |n|
    dev = iface(n)
    dx('router', "tc qdisc del dev #{dev} root 2>/dev/null; true")
    dx('router', "tc qdisc add dev #{dev} root netem #{spec}")
  end
  note "caller link #{spec}"
end

CALLERS = '{10.64.1.10, 10.64.4.10}'
# Path MTU per leg and direction, as the largest IP packet the router forwards (nil = open).
def set_mtu(c2r: nil, r2c: nil, r2d: nil, d2r: nil)
  rules = ['nft flush chain ip lab pathmtu']
  rules << "nft add rule ip lab pathmtu ip saddr #{CALLERS} ip daddr #{RELAY} ip length gt #{c2r} counter name drop_c2r drop" if c2r
  rules << "nft add rule ip lab pathmtu ip saddr #{RELAY} ip daddr #{CALLERS} ip length gt #{r2c} counter name drop_r2c drop" if r2c
  rules << "nft add rule ip lab pathmtu ip saddr #{RELAY} ip daddr 10.64.3.0/24 ip length gt #{r2d} counter name drop_r2d drop" if r2d
  rules << "nft add rule ip lab pathmtu ip saddr 10.64.3.0/24 ip daddr #{RELAY} ip length gt #{d2r} counter name drop_d2r drop" if d2r
  dx('router', rules.join(' && ').gsub('{', '\\{').gsub('}', '\\}'))
  note "path MTU c2r=#{c2r || 'open'} r2c=#{r2c || 'open'} r2d=#{r2d || 'open'} d2r=#{d2r || 'open'}"
end

def counters
  JSON.parse(dx('router', 'nft -j list counters'))['nftables'].filter_map { |e| e['counter'] }.to_h { |c| [c['name'], c['packets']] }
end

def reset_counters = dx('router', 'nft reset counters table ip lab >/dev/null')

def stop_procs
  %w[caller relay dest1 dest2].each { |c| dx(c, 'kill $(pgrep -f "^elp (relay|endpoint)") 2>/dev/null; pkill -x socat; true') }
  sleep 0.5
end

def spawn_in(c, log, env, cmd)
  envs = env.merge((ENV["ELP_EXTRA"] || "").split(",").to_h { |kv| kv.split("=", 2) }).map { |k, v| "#{k}='#{v}'" }.join(" ")
  sh('docker', 'exec', '-d', "elp-#{c}", 'sh', '-c', "#{envs} exec #{cmd} >> /out/#{log}.log 2>&1")
end

def services = "echo=tcp://127.0.0.1:7001,sink=tcp://127.0.0.1:7002,echo=udp://127.0.0.1:7003,ssh=tcp://127.0.0.1:22"

def start_relay(env = {})
  spawn_in('relay', 'relay', { 'RELAY_KEY' => '/lab/relay.pem' }.merge(env), 'elp relay')
end

def start_dest(c = 'dest1', env = {})
  spawn_in(c, 'endpoint', { 'KEY' => '/lab/dest.pem', 'RELAYS' => "#{RELAY}:4433", 'RELAY_ID' => id('relay'),
                            'SERVICES' => services, 'SERVICE_ALLOW' => "echo=*;sink=*;ssh=#{id('caller')}",
                            'DIRECT_LISTEN' => '0.0.0.0:5555' }.merge(env), 'elp endpoint')
end

def fwd(base, dest)
  "tcp:127.0.0.1:#{base + 1}=#{dest}/echo,tcp:127.0.0.1:#{base + 2}=#{dest}/sink,udp:127.0.0.1:#{base + 3}=#{dest}/echo," \
    "tcp:127.0.0.1:#{base + 22}=#{dest}/ssh,tcp:127.0.0.1:#{base + 9}=#{dest}/nope"
end

def start_caller(env = {}, log: 'caller')
  d = id('dest')
  spawn_in('caller', log, { 'KEY' => '/lab/caller.pem', 'RELAYS' => "#{RELAY}:4433", 'RELAY_ID' => id('relay'),
                            'FORWARDS' => fwd(7100, d) }.merge(env), 'elp endpoint')
end

def start_baselines
  d = id('dest')
  spawn_in('caller', 'caller-direct', { 'KEY' => '/lab/caller.pem', 'DIRECT_PEER' => "#{DEST1}:5555", 'FORWARDS' => fwd(7200, d) }, 'elp endpoint')
  spawn_in('caller', 'caller-single', { 'KEY' => '/lab/caller.pem', 'DIRECT_PEER' => "#{RELAY}:5555", 'FORWARDS' => fwd(7300, d) }, 'elp endpoint')
  [['TCP4-LISTEN:7401,fork,reuseaddr', "TCP4:#{DEST1}:7001"], ['TCP4-LISTEN:7402,fork,reuseaddr', "TCP4:#{DEST1}:7002"],
   ['UDP4-LISTEN:7403,fork,reuseaddr', "UDP4:#{DEST1}:7003"], ['UDP4-LISTEN:5555,fork,reuseaddr', "UDP4:#{DEST1}:5555"]].each do |l, r|
    sh('docker', 'exec', '-d', 'elp-relay', 'sh', '-c', "exec socat -T 60 #{l} #{r} >> /out/socat.log 2>&1")
  end
end

def fresh_logs
  %w[caller relay dest1 dest2].each { |c| dx(c, 'rm -f /out/relay.log /out/endpoint.log /out/caller*.log /out/socat.log; true') }
end

def wait_for(c, log, pattern, timeout = 15)
  deadline = Time.now + timeout
  until Time.now > deadline
    return true if dx(c, "grep -c '#{pattern}' /out/#{log}.log", ok: false).to_i.positive?
    sleep 0.2
  end
  false
end

def save_logs(dir)
  FileUtils.mkdir_p(dir)
  { 'caller' => %w[caller caller-direct caller-single caller2], 'relay' => %w[relay socat], 'dest1' => %w[endpoint], 'dest2' => %w[endpoint] }.each do |c, logs|
    logs.each do |l|
      out = dx(c, "cat /out/#{l}.log 2>/dev/null", ok: false)
      File.write(File.join(dir, "#{c}-#{l}.log"), out) unless out.empty?
    end
  end
end

def standard_start(relay_env: {}, dest_env: {}, baselines: false)
  stop_procs
  fresh_logs
  start_relay(relay_env)
  sleep 0.3
  start_dest('dest1', dest_env)
  start_caller
  start_baselines if baselines
  raise 'dest tunnel' unless wait_for('dest1', 'endpoint', 'tunnel .* up')
  raise 'caller tunnel' unless wait_for('caller', 'caller', 'tunnel .* up')
end

def run_probe(args) = JSON.parse(dx('caller', "elp probe #{args}").lines.last)

def ping_rtt(from, to)
  out = dx(from, "ping -c 10 -i 0.2 -q #{to}", ok: false)
  out[%r{= [\d.]+/([\d.]+)/}, 1]&.to_f
end

def cpu_ticks
  { 'relay' => %w[relay relay], 'dest1' => %w[dest1 endpoint], 'caller' => %w[caller endpoint] }.to_h do |name, (c, pat)|
    t = dx(c, "for p in $(pgrep -f 'elp #{pat}'); do awk '{print $14+$15}' /proc/$p/stat; done | awk '{s+=$1} END {print s+0}'", ok: false).to_i
    [name, t]
  end
end

PATHS = {
  'plain-direct' => [DEST1, 7001, 7003, 7002],
  'plain-relay' => [RELAY, 7401, 7403, 7402],
  'quic-direct' => ['127.0.0.1', 7201, 7203, 7202],
  'quic-relay' => ['127.0.0.1', 7301, 7303, 7302],
  'nested' => ['127.0.0.1', 7101, 7103, 7102],
}.freeze

def perf(profile, spec, caller_spec: nil, secs: 20)
  standard_start(baselines: true)
  netem(spec)
  caller_shape(caller_spec) if caller_spec
  sleep 1
  rtt = { 'caller-dest1' => ping_rtt('caller', DEST1), 'caller-relay' => ping_rtt('caller', RELAY), 'relay-dest1' => ping_rtt('relay', DEST1) }
  results = { 'profile' => profile, 'netem' => spec, 'caller_link' => caller_spec, 'ping_ms' => rtt, 'paths' => {} }
  PATHS.select { |n, _| ENV["ELP_PATHS"].nil? || ENV["ELP_PATHS"].split(",").include?(n) }.each do |name, (host, echo, udp, bulk)|
    # Cold connection: first TCP echo through the path (opens the link for Endpoint paths).
    cold = JSON.parse(dx('caller', "elp once #{host}:#{echo}").lines.last)
    idle = run_probe("--echo #{host}:#{echo} --udp #{host}:#{udp} --secs 10")
    t0 = cpu_ticks
    loaded = run_probe("--echo #{host}:#{echo} --udp #{host}:#{udp} --bulk #{host}:#{bulk} --dir #{ENV["ELP_DIR"] || "down"} --secs #{secs}")
    t1 = cpu_ticks
    cpu = t1.to_h { |k, v| [k, ((v - t0[k]) / secs.to_f).round(1)] } # percent of one core (100 ticks/s)
    results['paths'][name] = { 'cold_ms' => cold['ms'], 'idle' => idle, 'loaded' => loaded, 'cpu_pct' => cpu }
    note "#{profile} #{name}: idle echo p95 #{idle.dig('echo', 'rtt', 'p95')} loaded p95 #{loaded.dig('echo', 'rtt', 'p95')} bulk #{loaded.dig('bulk', 'mbps')} Mbps"
  end
  netem(nil)
  dir = File.join(OUT, "perf-#{profile}#{ENV["ELP_TAG"]}")
  save_logs(dir)
  File.write(File.join(dir, 'result.json'), JSON.pretty_generate(results))
  results
end

def functional
  dir = File.join(OUT, 'functional')
  FileUtils.mkdir_p(dir)
  r = {}
  standard_start
  r['ssh'] = dx('caller', "ssh -p 7122 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes root@127.0.0.1 'echo ssh-ok; hostname -i'", ok: false).strip
  r['tcp_echo'] = JSON.parse(dx('caller', 'elp once 127.0.0.1:7101').lines.last)
  r['udp'] = JSON.parse(dx('caller', 'elp udpmax 127.0.0.1:7103').lines.last)
  r['unknown_service'] = JSON.parse(dx('caller', 'elp once 127.0.0.1:7109').lines.last)
  save_logs(File.join(dir, 'basic'))

  # Denied caller (Relay allow-peers) vs unknown identity: both must look the same.
  # `other` is allowed for everyone but has no hosting connection.
  standard_start(relay_env: { 'ALLOW' => "#{id('dest')}=#{id('caller2')};#{id('other')}=*" })
  r['relay_denied'] = JSON.parse(dx('caller', 'elp once 127.0.0.1:7101').lines.last)
  spawn_in('caller', 'caller2', { 'KEY' => '/lab/caller.pem', 'RELAYS' => "#{RELAY}:4433", 'RELAY_ID' => id('relay'),
                                  'FORWARDS' => "tcp:127.0.0.1:7501=#{id('other')}/echo" }, 'elp endpoint')
  sleep 1.5
  r['unknown_identity'] = JSON.parse(dx('caller', 'elp once 127.0.0.1:7501').lines.last)
  save_logs(File.join(dir, 'deny'))

  # Service allow-peers denies the caller: the per-flow reset matches an unknown Service.
  standard_start(dest_env: { 'SERVICE_ALLOW' => "echo=#{id('caller2')};sink=*;ssh=*" })
  r['service_denied'] = JSON.parse(dx('caller', 'elp once 127.0.0.1:7101').lines.last)
  r['service_unknown'] = JSON.parse(dx('caller', 'elp once 127.0.0.1:7109').lines.last)
  save_logs(File.join(dir, 'service-deny'))

  # Pinned target binding: a misrouting Relay places the link on another identity.
  stop_procs
  fresh_logs
  start_relay('MISROUTE' => '1')
  sleep 0.3
  start_dest('dest2', 'KEY' => '/lab/other.pem')
  start_caller
  wait_for('caller', 'caller', 'tunnel .* up')
  wait_for('dest2', 'endpoint', 'tunnel .* up')
  r['misrouted'] = JSON.parse(dx('caller', 'elp once 127.0.0.1:7101').lines.last)
  save_logs(File.join(dir, 'misroute'))

  # A lying Relay announces the wrong caller: the destination's cross-check closes the link.
  standard_start(relay_env: { 'LIE_CALLER' => '1' })
  r['lying_relay'] = JSON.parse(dx('caller', 'elp once 127.0.0.1:7101').lines.last)
  save_logs(File.join(dir, 'lie'))
  File.write(File.join(dir, 'result.json'), JSON.pretty_generate(r))
  puts JSON.pretty_generate(r)
end

# Packet-size floor: one leg/direction limited at a time, fresh Tunnels for each trial.
def floor(legs = %w[c2r r2c r2d d2r], mtus = [1500, 1360, 1340, 1330, 1320, 1310, 1300, 1290, 1280])
  dir = File.join(OUT, 'floor')
  FileUtils.mkdir_p(dir)
  rows = []
  legs.each do |leg|
    mtus.each do |mtu|
      stop_procs
      set_mtu(leg.to_sym => mtu)
      reset_counters
      fresh_logs
      start_relay
      sleep 0.3
      start_dest
      start_caller
      wait_for('dest1', 'endpoint', 'tunnel .* up')
      wait_for('caller', 'caller', 'tunnel .* up')
      sleep 4 # let PMTUD settle on the Tunnels
      once = JSON.parse(dx('caller', 'elp once 127.0.0.1:7101').lines.last)
      um = once['outcome'] == 'ok' ? JSON.parse(dx('caller', 'elp udpmax 127.0.0.1:7103').lines.last) : {}
      sleep 2.5
      clog = dx('caller', 'cat /out/caller.log')
      dlog = dx('dest1', 'cat /out/endpoint.log')
      rlog = dx('relay', 'cat /out/relay.log')
      ceil = ->(log) { log.scan(/"tunnel_ceilings":\[(\d*)\]/).last&.first&.to_i }
      inner = clog.scan(/"inner_dgram_ceilings":\[(\d*)\]/).last&.first&.to_i
      link_err = clog[/link to \S+ failed after .*$/]
      row = { 'leg' => leg, 'path_mtu' => mtu, 'caller_tunnel_ceiling' => ceil.(clog), 'dest_tunnel_ceiling' => ceil.(dlog),
              'inner_dgram_ceiling' => inner, 'tcp' => once['outcome'], 'tcp_ms' => once['ms'],
              'max_udp' => um['max_udp_payload'], 'ok_1200' => um['ok_1200'], 'link_error' => link_err,
              'relay_reject' => rlog[/reject .*$/], 'counters' => counters }
      rows << row
      note "floor #{leg} #{mtu}: #{row.reject { |k, _| k == 'counters' }.to_json}"
      save_logs(File.join(dir, "#{leg}-#{mtu}"))
    end
  end
  set_mtu
  File.write(File.join(dir, 'result.json'), JSON.pretty_generate(rows))
end

def recovery_run(name, secs:, at:)
  log = "/out/recovery-#{name}.log"
  sh('docker', 'exec', '-d', 'elp-caller', 'sh', '-c', "exec elp recovery --echo 127.0.0.1:7101 --udp 127.0.0.1:7103 --bulk 127.0.0.1:7102 --secs #{secs} > #{log} 2>&1")
  sleep at
  event = now_ms
  yield
  sleep secs - at + 2
  out = dx('caller', "cat #{log}")
  [event, out]
end

def summarize_recovery(event, out)
  ev = out.lines.map(&:split).select { |l| l[1] == 'R' }
  after = ev.select { |l| l[0].to_i > event }
  first_ok = ->(kind) { after.find { |l| l[2] == kind && l[3] == 'ok' }&.first&.to_i&.-(event) }
  broke = ->(kind) { ev.find { |l| l[2] == kind && l[3] != 'ok' && l[3] != 'progress' }&.then { |l| [l[0].to_i - event, l[3..].join(' ')] } }
  bulk = ev.select { |l| l[2] == 'bulk' }
  {
    'long_tcp_first_failure' => broke.('long_tcp'), 'long_tcp_ok_after' => after.count { |l| l[2] == 'long_tcp' && l[3] == 'ok' },
    'long_udp_lost_after' => after.count { |l| l[2] == 'long_udp' && l[3] == 'lost' },
    'long_udp_first_ok_after_ms' => first_ok.('long_udp'),
    'long_udp_ok_after' => after.count { |l| l[2] == 'long_udp' && l[3] == 'ok' },
    'canary_failures_after' => after.count { |l| l[2] == 'canary' && l[3] != 'ok' },
    'canary_first_ok_after_ms' => first_ok.('canary'),
    'bulk_end' => bulk.reject { |l| l[3] == 'progress' }.map { |l| [l[0].to_i - event, l[3..].join(' ')] },
    'bulk_last_bytes' => bulk.last&.last,
  }
end

def migrate
  dir = File.join(OUT, 'migrate')
  standard_start
  netem('delay 5ms')
  caller_shape('delay 5ms rate 50mbit')
  dx('caller', 'elp once 127.0.0.1:7101')
  sh('docker', 'network', 'connect', '--ip', '10.64.4.10', 'elp-c2', 'elp-caller')
  dx('caller', "for i in /sys/class/net/eth*; do ethtool -K $(basename $i) tx-udp-segmentation off >/dev/null 2>&1; done; true")
  event, out = recovery_run('migrate', secs: 30, at: 8) do
    # The caller's network changes: routes move to the new interface, and the old one goes away.
    dx('caller', 'ip route replace 10.64.2.0/24 via 10.64.4.254 && ip route replace 10.64.3.0/24 via 10.64.4.254')
    sh('docker', 'network', 'disconnect', 'elp-c', 'elp-caller')
  end
  netem(nil)
  save_logs(dir)
  File.write(File.join(dir, 'recovery.log'), out)
  s = summarize_recovery(event, out)
  s['relay_saw'] = dx('relay', 'cat /out/relay.log').lines.grep(/tunnel .* up|closed/).map(&:strip)
  File.write(File.join(dir, 'result.json'), JSON.pretty_generate(s))
  puts JSON.pretty_generate(s)
  # Put the caller back on its original network for later scenarios.
  sh('docker', 'network', 'connect', '--ip', '10.64.1.10', 'elp-c', 'elp-caller')
  sh('docker', 'network', 'disconnect', 'elp-c2', 'elp-caller')
  dx('caller', 'ip route replace 10.64.2.0/24 via 10.64.1.254 && ip route replace 10.64.3.0/24 via 10.64.1.254; for i in /sys/class/net/eth*; do ethtool -K $(basename $i) tx-udp-segmentation off >/dev/null 2>&1; done; true')
end

def restart(reset_key)
  name = reset_key ? 'restart-reset-key' : 'restart'
  dir = File.join(OUT, name)
  env = reset_key ? { 'RESET_KEY' => 'lab-reset-secret' } : {}
  standard_start(relay_env: env)
  netem('delay 5ms')
  caller_shape('delay 5ms rate 50mbit')
  dx('caller', 'elp once 127.0.0.1:7101')
  event, out = recovery_run(name, secs: 90, at: 8) do
    dx('relay', 'kill -9 $(pgrep -f "^elp relay"); true')
    sleep 2
    start_relay(env)
    note 'relay restarted'
  end
  netem(nil)
  save_logs(dir)
  File.write(File.join(dir, 'recovery.log'), out)
  s = summarize_recovery(event, out)
  s['caller_tunnel_events'] = dx('caller', 'cat /out/caller.log').lines.grep(/tunnel|link to/).map(&:strip)
  s['dest_tunnel_events'] = dx('dest1', 'cat /out/endpoint.log').lines.grep(/tunnel|link /).map(&:strip)
  File.write(File.join(dir, 'result.json'), JSON.pretty_generate(s))
  puts JSON.pretty_generate(s)
end

# Placement and failover across two destination replicas with the same identity.
def failover(signal)
  dir = File.join(OUT, "failover-#{signal}")
  stop_procs
  fresh_logs
  start_relay
  sleep 0.3
  start_dest('dest1')
  sleep 0.5
  start_dest('dest2')
  start_caller
  spawn_in('caller', 'caller2', { 'KEY' => '/lab/caller2.pem', 'RELAYS' => "#{RELAY}:4433", 'RELAY_ID' => id('relay'),
                                  'FORWARDS' => "tcp:127.0.0.1:7501=#{id('dest')}/echo" }, 'elp endpoint')
  wait_for('dest2', 'endpoint', 'tunnel .* up')
  wait_for('caller', 'caller', 'tunnel .* up')
  wait_for('caller', 'caller2', 'tunnel .* up')
  netem('delay 5ms')
  a = dx('caller', 'elp once 127.0.0.1:7101')
  b = dx('caller', 'elp once 127.0.0.1:7501')
  placement = dx('relay', 'cat /out/relay.log').lines.grep(/link \d+:\d+ <->/).map(&:strip)
  note "placement: #{placement}"
  # Kill whichever replica holds the caller's link.
  holder = dx('dest1', 'cat /out/endpoint.log').include?('inner link from') ? 'dest1' : 'dest2'
  event, out = recovery_run("failover-#{signal}", secs: 80, at: 5) do
    dx(holder, "kill -#{signal} $(pgrep -f '^elp endpoint'); true")
    note "killed #{holder} with #{signal}"
  end
  netem(nil)
  save_logs(dir)
  File.write(File.join(dir, 'recovery.log'), out)
  s = summarize_recovery(event, out)
  s['placement'] = placement
  s['first_flows'] = [a, b].map(&:strip)
  s['killed'] = holder
  s['relay_after'] = dx('relay', 'cat /out/relay.log').lines.grep(/link|closed|reject/).map(&:strip).last(12)
  File.write(File.join(dir, 'result.json'), JSON.pretty_generate(s))
  puts JSON.pretty_generate(s)
end

# Mid-transfer shrink of one leg below or above the floor.
def shrink(leg, mtu)
  dir = File.join(OUT, "shrink-#{leg}-#{mtu}")
  standard_start
  netem('delay 5ms')
  caller_shape('delay 5ms rate 50mbit')
  dx('caller', 'elp once 127.0.0.1:7101')
  reset_counters
  event, out = recovery_run("shrink-#{leg}-#{mtu}", secs: 40, at: 6) { set_mtu(leg.to_sym => mtu) }
  set_mtu
  netem(nil)
  save_logs(dir)
  File.write(File.join(dir, 'recovery.log'), out)
  s = summarize_recovery(event, out)
  s['counters'] = counters
  s['udp_max_after'] = JSON.parse(dx('caller', 'elp udpmax 127.0.0.1:7103').lines.last) rescue nil
  s['caller_events'] = dx('caller', 'cat /out/caller.log').lines.grep(/link|dropped|tunnel/).map(&:strip)
  s['relay_last_stats'] = dx('relay', 'cat /out/relay.log').lines.grep(/stats/).last&.strip
  File.write(File.join(dir, 'result.json'), JSON.pretty_generate(s))
  puts JSON.pretty_generate(s)
end

cmd = ARGV.shift
case cmd
when 'up' then up
when 'down' then down
when 'functional' then functional
when 'perf'
  which = ARGV.first || 'all'
  profiles = {
    'clean' => ['delay 5ms', nil],
    'loss1' => ['delay 5ms loss 1%', nil],
    'loss3' => ['delay 5ms loss 3%', nil],
    'constrained' => ['delay 5ms', 'delay 5ms rate 20mbit limit 200'],
    'constrained-all' => ['delay 5ms rate 20mbit limit 200', nil],
  }
  profiles.select { |k, _| which == 'all' || which.split(',').include?(k) }.each { |k, (s, c)| perf(k, s, caller_spec: c) }
when 'floor' then floor(*[ARGV[0]&.split(','), ARGV[1]&.split(',')&.map(&:to_i)].compact)
when 'migrate' then migrate
when 'restart' then restart(ARGV.first == 'reset-key')
when 'failover' then failover(ARGV.first || 'TERM')
when 'shrink' then shrink(ARGV[0], ARGV[1].to_i)
else abort "unknown command #{cmd}"
end
