#!/usr/bin/env ruby
# PROTOTYPE (#180) Docker lab harness. Runs against the active Docker context.
#
# Topology (all disposable, prefixed pq180-):
#   chrome 10.80.0.10 --pub-- relay 10.80.0.2 / 10.81.0.2 --a-- router 10.81.0.254 / 10.82.0.254 --b-- endpoint 10.82.0.2 (+ Caddy :443)
# The router enforces a per-direction path MTU on Tunnel packets (nft drop by IP length, so a
# black hole, as Quinn and Chrome ignore ICMP), counts fragments and non-DF UDP, and can add
# netem loss/delay. Chrome reaches Caddy through the Tunnel (*.lab.test -> Relay) or directly
# (relay and router forward IP) for baselines.
#
# Usage: lab.rb OUT_DIR up|down|floor|shrink|...
require 'open3'
require 'json'
require 'fileutils'

IMG = 'pq180-lab'
NETS = { 'pq180-pub' => '10.80.0.0/24', 'pq180-a' => '10.81.0.0/24', 'pq180-b' => '10.82.0.0/24' }
HOSTS = %w[page a b c1 c2 c3 c4 c5 c6 c7 c8].map { |h| "#{h}.lab.test" }
OUT = File.expand_path(ARGV.shift || abort('usage: lab.rb OUT_DIR command...'))
FileUtils.mkdir_p(OUT)

def sh(*cmd, ok: true)
  out, st = Open3.capture2e(*cmd)
  raise "#{cmd.join(' ')} failed: #{out}" if ok && !st.success?
  out
end

def dx(container, script, ok: true) = sh('docker', 'exec', container, 'sh', '-c', script, ok: ok)
def now_ms = (Time.now.to_f * 1000).to_i
def note(msg)
  line = "H #{now_ms} #{msg}"
  puts line
  File.open(File.join(OUT, 'harness.log'), 'a') { |f| f.puts line }
end

def down
  %w[chrome relay router endpoint].each { |c| sh('docker', 'rm', '-f', "pq180-#{c}", ok: false) }
  NETS.each_key { |n| sh('docker', 'network', 'rm', n, ok: false) }
end

NFT = <<~NFT
  table ip lab {
    counter frags {}
    counter nodf_udp {}
    counter r2e_pkts {}
    counter e2r_pkts {}
    counter r2e_drop {}
    counter e2r_drop {}
    chain labfwd {
      type filter hook forward priority 0; policy accept;
      ip frag-off & 0x3fff != 0 counter name "frags"
      meta l4proto udp ip frag-off & 0x4000 == 0 counter name "nodf_udp"
      ip saddr 10.81.0.2 ip daddr 10.82.0.2 counter name "r2e_pkts"
      ip saddr 10.82.0.2 ip daddr 10.81.0.2 counter name "e2r_pkts"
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
    sh('docker', 'run', '-d', '--name', name, '--cap-add', 'NET_ADMIN', '--shm-size', '1g',
       '--network', first_net, '--ip', first_ip,
       '--sysctl', 'net.ipv4.ip_forward=1', '--sysctl', 'net.ipv4.conf.all.rp_filter=0',
       '--sysctl', 'net.ipv4.conf.default.rp_filter=0', IMG)
    rest.each { |n, ip| sh('docker', 'network', 'connect', '--ip', ip, n, name) }
  end
  start.('pq180-chrome', [['pq180-pub', '10.80.0.10']])
  start.('pq180-relay', [['pq180-pub', '10.80.0.2'], ['pq180-a', '10.81.0.2']])
  start.('pq180-router', [['pq180-a', '10.81.0.254'], ['pq180-b', '10.82.0.254']])
  start.('pq180-endpoint', [['pq180-b', '10.82.0.2']])
  dx('pq180-chrome', 'ip route add 10.82.0.0/24 via 10.80.0.2')
  dx('pq180-relay', 'ip route add 10.82.0.0/24 via 10.81.0.254')
  dx('pq180-router', 'ip route add 10.80.0.0/24 via 10.81.0.2')
  dx('pq180-endpoint', 'ip route add 10.81.0.0/24 via 10.82.0.254 && ip route add 10.80.0.0/24 via 10.82.0.254')
  Open3.capture2e('docker', 'exec', '-i', 'pq180-router', 'nft', '-f', '-', stdin_data: NFT).then do |out, st|
    raise "nft: #{out}" unless st.success?
  end
  dx('pq180-endpoint', 'mkdir -p /out && cd /lab && caddy start --config /lab/certs/Caddyfile --adapter caddyfile > /out/caddy.log 2>&1')
  # veth passes UDP GSO batches unsegmented; segment in software so the router sees real packets.
  %w[chrome relay router endpoint].each do |c|
    extra = c == "router" ? "gro off" : "gro on"
    dx("pq180-#{c}", "mkdir -p /out; for i in /sys/class/net/eth*; do ethtool -K $(basename $i) tx-udp-segmentation off #{extra} >/dev/null 2>&1; done; true")
  end
  dx('pq180-chrome', 'ping -c1 -W2 10.82.0.2')
  note 'lab up'
end

# Path MTU per direction, as the largest IP packet the router forwards (nil = unconstrained).
def set_mtu(r2e: nil, e2r: nil)
  rules = ['nft flush chain ip lab pathmtu']
  rules << "nft add rule ip lab pathmtu ip saddr 10.81.0.2 ip daddr 10.82.0.2 ip length gt #{r2e} counter name r2e_drop drop" if r2e
  rules << "nft add rule ip lab pathmtu ip saddr 10.82.0.2 ip daddr 10.81.0.2 ip length gt #{e2r} counter name e2r_drop drop" if e2r
  dx('pq180-router', rules.join(' && '))
  note "path MTU r2e=#{r2e || 'open'} e2r=#{e2r || 'open'}"
end

def netem(spec)
  %w[eth0 eth1].each do |dev|
    dx('pq180-router', "tc qdisc del dev #{dev} root 2>/dev/null; true")
    dx('pq180-router', "tc qdisc add dev #{dev} root netem #{spec}") if spec
  end
  note "netem #{spec || 'off'}"
end

def counters
  JSON.parse(dx('pq180-router', 'nft -j list counters'))['nftables']
      .filter_map { |e| e['counter'] }
      .to_h { |c| [c['name'], c['packets']] }
end

def reset_counters = dx('pq180-router', 'nft reset counters table ip lab >/dev/null')

def stop_procs
  dx('pq180-relay', 'pkill -x pq180; true')
  dx('pq180-endpoint', 'pkill -x pq180; true')
  sleep 0.5
end

def start_relay(env = {})
  vars = { 'RELAY_HOST' => 'relay.lab.test', 'QUIC_HOSTS' => HOSTS.join(',') }.merge(env)
  envs = vars.map { |k, v| "#{k}=#{v}" }.join(' ')
  sh('docker', 'exec', '-d', 'pq180-relay', 'sh', '-c', "#{envs} exec pq180 relay-proc >> /out/relay.log 2>&1")
end

def start_endpoint(env = {})
  vars = { 'RELAY_ADDR' => '10.81.0.2:443', 'RELAY_HOST' => 'relay.lab.test', 'SERVICES' => '*=127.0.0.1:443', 'TCP_BACKEND' => '127.0.0.1:443' }.merge(env)
  envs = vars.map { |k, v| "#{k}=#{v}" }.join(' ')
  sh('docker', 'exec', '-d', 'pq180-endpoint', 'sh', '-c', "#{envs} exec pq180 endpoint-proc >> /out/endpoint.log 2>&1")
end

def fresh_logs
  dx('pq180-relay', ': > /out/relay.log')
  dx('pq180-endpoint', ': > /out/endpoint.log')
end

def wait_tunnel(timeout = 15)
  deadline = Time.now + timeout
  until Time.now > deadline
    return true if dx('pq180-endpoint', 'grep -c "session up" /out/endpoint.log', ok: false).to_i.positive?
    sleep 0.2
  end
  false
end

# Run Chrome on the driver page; yields each LAB console line (parsed) as it arrives.
def chrome(query, direct: false, force_quic: true, timeout: 150, extra: [])
  map = direct ? 'MAP *.lab.test 10.82.0.2' : 'MAP page.lab.test 10.82.0.2, MAP *.lab.test 10.80.0.2'
  flags = [
    '--headless=new', '--no-sandbox', '--disable-gpu', '--disable-dev-shm-usage', '--no-first-run',
    '--disable-background-networking', '--disable-component-update', '--disable-sync', '--disable-domain-reliability',
    '--enable-logging=stderr', '--v=0', '--user-data-dir=/tmp/prof',
    "--host-resolver-rules='#{map}'",
    '--ignore-certificate-errors-spki-list=$(cat /lab/certs/spki.txt)',
    '--log-net-log=/out/netlog.json', '--net-log-capture-mode=Default'
  ]
  flags << "--origin-to-force-quic-on='*'" if force_quic
  flags += extra
  cmd = "rm -rf /tmp/prof; exec timeout #{timeout} chromium #{flags.join(' ')} 'https://page.lab.test/run.html?#{query}' 2>&1"
  lines = []
  Open3.popen2e('docker', 'exec', 'pq180-chrome', 'sh', '-c', cmd) do |_in, out, wait|
    out.each_line do |raw|
      lines << raw
      next unless (m = raw.match(/"LAB (\d+) (\d+) (.*)", source/))
      entry = { at: m[1].to_i, t: m[2].to_i, msg: m[3].gsub('\\"', '"') }
      yield entry if block_given?
      if entry[:msg].start_with?('DONE')
        dx('pq180-chrome', 'pkill -x chromium; true')
        break
      end
    end
    wait.value
  end
  dx('pq180-chrome', 'pkill -x chromium; true')
  lines
end

def collect(name)
  dir = File.join(OUT, name)
  FileUtils.mkdir_p(dir)
  { 'pq180-relay' => 'relay.log', 'pq180-endpoint' => 'endpoint.log', 'pq180-chrome' => 'netlog.json' }.each do |c, f|
    sh('docker', 'cp', "#{c}:/out/#{f}", File.join(dir, f), ok: false)
  end
  dir
end

def last_status(log, who)
  File.readlines(log).reverse.find { |l| l.include?(" #{who} ceiling=") }&.strip
end

def statuses(log, who)
  File.readlines(log).select { |l| l.include?(" #{who} ceiling=") }.map do |l|
    { at: l.split[1].to_i, ceiling: l[/ceiling=(\S+)/, 1], mtu: l[/mtu=(\d+)/, 1].to_i, bh: l[/black_holes=(\d+)/, 1].to_i }
  end
end

# ---- Check 1a: per-direction floor on a fresh Tunnel ---------------------------------------------
def floor(dir, mtus, env = {})
  mtus.each do |mtu|
    name = "floor-#{dir}-#{mtu}"
    stop_procs
    fresh_logs
    set_mtu(**{ dir.to_sym => mtu })
    reset_counters
    start_relay(env)
    sleep 0.3
    start_endpoint(env)
    up_ok = wait_tunnel
    sleep 3 # let PLPMTUD settle
    results = []
    chrome('s=floor', timeout: 60) { |e| results << e[:msg] if e[:msg] =~ /^(small|mid)/ }
    sleep 0.5
    c = counters
    d = collect(name)
    rel = last_status(File.join(d, 'relay.log'), 'relay')
    ep = last_status(File.join(d, 'endpoint.log'), 'endpoint')
    summary = { trial: name, tunnel: up_ok, relay: rel&.split&.drop(3)&.join(' '), endpoint: ep&.split&.drop(3)&.join(' '), chrome: results, counters: c }
    File.write(File.join(d, 'summary.json'), JSON.pretty_generate(summary))
    note JSON.generate(summary)
  end
end

# ---- Check 1b: shrink mid-download, fresh connections probe admission ---------------------------
def shrink(name, r2e: nil, e2r: nil, env: {}, probes: '10,20,35,50,70,90,110', delay: 5)
  stop_procs
  fresh_logs
  set_mtu
  reset_counters
  start_relay(env)
  sleep 0.3
  start_endpoint(env)
  wait_tunnel
  sleep 3
  events = []
  shrunk = false
  chrome("s=shrink&probes=#{probes}", timeout: 200) do |e|
    events << e
    puts "  chrome +#{e[:t]} #{e[:msg][0, 160]}" unless e[:msg].include?('progress')
    next unless e[:msg] == 'MARK BIG_START' && !shrunk
    shrunk = true
    Thread.new do
      sleep delay
      set_mtu(r2e: r2e, e2r: e2r)
    end
  end
  c = counters
  d = collect(name)
  File.write(File.join(d, 'chrome-events.json'), JSON.pretty_generate(events))
  File.write(File.join(d, 'counters.json'), JSON.pretty_generate(c))
  note "#{name} counters #{c}"
  d
end

# ---- Check 2: interference and expiry ---------------------------------------------------------------
def mix(name, direct:, loss: nil, secs: 20)
  netem(loss)
  unless direct
    stop_procs; fresh_logs; start_relay; sleep 0.3; start_endpoint; wait_tunnel; sleep 2
  end
  result = nil
  chrome("s=mix&secs=#{secs}", direct: direct, timeout: secs + 60) do |e|
    puts "  chrome +#{e[:t]} #{e[:msg][0, 200]}" unless e[:msg].include?("progress")
    result = JSON.parse(e[:msg].sub("RESULT ", "")) if e[:msg].start_with?("RESULT")
  end
  d = collect(name)
  File.write(File.join(d, "result.json"), JSON.pretty_generate(result))
  note "#{name} #{JSON.generate(result)}"
  netem(nil)
end

def expiry(name, assoc_idle: 8, idle: 15)
  stop_procs; fresh_logs; start_relay("ASSOC_IDLE_SECS" => assoc_idle); sleep 0.3; start_endpoint; wait_tunnel; sleep 2
  events = []
  chrome("s=expiry&idle=#{idle}", timeout: idle + 120) do |e|
    events << e
    puts "  chrome +#{e[:t]} #{e[:msg][0, 200]}" unless e[:msg].include?("progress") && e[:t] % 5000 > 1000
  end
  d = collect(name)
  File.write(File.join(d, "chrome-events.json"), JSON.pretty_generate(events))
end

# ---- Check 3: Relay restart mid-download ------------------------------------------------------------
def restart(name, force_quic:, after: 5, down_for: 2, rate: "rate 20mbit", until_s: 120, env: {})
  netem(rate)
  stop_procs; fresh_logs; start_relay(env); sleep 0.3; start_endpoint; wait_tunnel; sleep 2
  events = []
  fired = false
  q = "s=restart&until=#{until_s}"
  chrome(q, force_quic: force_quic, timeout: until_s + 90) do |e|
    events << e
    puts "  chrome +#{e[:t]} #{e[:msg][0, 200]}" unless e[:msg].include?("progress") && e[:t] % 5000 > 1000
    next unless e[:msg] == "MARK BIG_START" && !fired
    fired = true
    Thread.new do
      sleep after
      dx("pq180-relay", "pkill -x pq180; true")
      note "relay killed"
      sleep down_for
      start_relay(env)
      note "relay restarted"
    end
  end
  d = collect(name)
  File.write(File.join(d, "chrome-events.json"), JSON.pretty_generate(events))
  netem(nil)
end

cmd = ARGV.shift
case cmd
when 'up' then up
when 'down' then down
when 'floor' then floor(ARGV[0], ARGV[1].split(',').map(&:to_i), ARGV[2..].to_h { |kv| kv.split('=', 2) })
when 'shrink'
  opts = ARGV[1..].to_h { |kv| kv.split('=', 2) }
  env = opts.select { |k, _| k == k.upcase }
  shrink(ARGV[0], r2e: opts['r2e']&.to_i, e2r: opts['e2r']&.to_i, env: env, probes: opts['probes'] || '10,20,35,50,70,90,110')
when 'mix' then mix(ARGV[0], direct: ARGV[1] == 'direct', loss: ARGV[2], secs: (ARGV[3] || 20).to_i)
when 'expiry' then expiry(ARGV[0], assoc_idle: (ARGV[1] || 8).to_i, idle: (ARGV[2] || 15).to_i)
when 'restart' then restart(ARGV[0], force_quic: ARGV[1] == 'quic', until_s: (ARGV[2] || 120).to_i, env: ARGV[3..].to_h { |kv| kv.split("=", 2) })
when 'chrome'
  chrome(ARGV[0] || 's=floor', direct: ARGV[1] == 'direct') { |e| puts "+#{e[:t]} #{e[:msg]}" }.then { |l| File.write(File.join(OUT, 'chrome-raw.log'), l.join) }
when 'procs'
  stop_procs; fresh_logs; start_relay; sleep 0.3; start_endpoint; p wait_tunnel
when 'netem' then netem(ARGV.empty? ? nil : ARGV.join(" "))
when 'run'
  env = ARGV[2..].to_h { |kv| kv.split("=", 2) }
  stop_procs; fresh_logs; start_relay(env); sleep 0.3; start_endpoint(env); wait_tunnel; sleep 2
  ev = []
  chrome(ARGV[1], force_quic: env.delete("FORCE_QUIC") != "0", timeout: 240) { |e| ev << e; puts "  chrome +#{e[:t]} #{e[:msg][0, 200]}" unless e[:msg].include?("progress") && e[:t] % 5000 > 1000 }
  d = collect(ARGV[0]); File.write(File.join(d, "chrome-events.json"), JSON.pretty_generate(ev))
when 'sh'
  puts dx(ARGV[0], ARGV[1], ok: false)
else
  abort "unknown command #{cmd}"
end
