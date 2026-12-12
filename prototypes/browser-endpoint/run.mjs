// PROTOTYPE for #553, throwaway. Runs every layer once in headless stock Chrome and asserts it.
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { createInterface } from 'node:readline'
import { release } from 'node:os'
import { chromium } from 'playwright-core'

mkdirSync('out', { recursive: true })
const children = []
const servers = []
async function start(name, ...args) {
  return startWith({}, name, ...args)
}
async function startWith(env, name, ...args) {
  const child = spawn('./target/debug/browser-endpoint-prototype', args, { stdio: ['ignore', 'pipe', 'inherit'], env: { ...process.env, ...env } })
  children.push(child)
  const events = []
  const lines = createInterface({ input: child.stdout })
  const first = once(lines, 'line')
  lines.on('line', (line) => events.push(JSON.parse(line)))
  return { name, events, ...JSON.parse((await first)[0]) }
}
async function serve() {
  const types = { html: 'text/html', js: 'text/javascript', wasm: 'application/wasm' }
  const server = createServer((request, response) => {
    const file = { '/': 'index.html', '/endpoint.js': 'endpoint.js', '/link.wasm': 'link.wasm', '/wasm_exec.js': 'wasm_exec.js' }[request.url]
    if (!file) return response.writeHead(404).end()
    response.writeHead(200, { 'content-type': types[file.split('.').pop()] }).end(readFileSync(`page/${file}`))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  servers.push(server)
  return `http://127.0.0.1:${server.address().port}`
}
const has = (file, ...needles) => needles.map((needle) => readFileSync(file).includes(needle))
const wire = (relay) => ({ addr: relay.addr, cert: relay.cert })

const browser = await chromium.launch({ channel: 'chrome', chromiumSandbox: true, args: process.env.NETLOG ? [`--log-net-log=${process.env.NETLOG}`] : [] })
const deadline = setTimeout(() => { console.error('deadline'); process.exit(2) }, 85_000)
const result = { chrome: browser.version(), os: `Darwin ${release()}`, checks: [] }
const check = (name, actual, expected) => { assert.deepEqual(actual, expected, name); result.checks.push(name) }
try {
  const origin = await serve()
  const otherOrigin = await serve()
  const page = await browser.newPage()
  page.on('pageerror', (error) => console.error('page', error))
  page.on('console', (message) => message.type() === 'error' && console.error('console', message.text()))
  await page.goto(origin)
  const { spki, privateKeyExport } = await page.evaluate(() => setup())
  check('the identity key is not extractable', privateKeyExport, 'InvalidAccessError')

  const peer = await start('peer', 'peer', spki)
  const impostor = await start('impostor', 'peer', spki)
  const core = await start('core', 'core', spki)
  const good = await start('relay', 'relay', spki, origin, JSON.stringify({ [peer.extra.identity]: peer.addr }), 'out')
  mkdirSync('out/lying', { recursive: true })
  const lying = await start('lying relay', 'relay', spki, origin, JSON.stringify({ [peer.extra.identity]: impostor.addr }), 'out/lying')

  // Layer 0: native admission is unchanged, so a browser without a client certificate is refused.
  result.core = await page.evaluate((r) => refusedConnect(r), wire(core))
  assert.match(result.core, /^WebTransportError/)
  await new Promise((resolve) => setTimeout(resolve, 200))
  result.coreEvents = core.events.slice(1)
  check('Core mTLS refuses the browser', result.coreEvents.length > 0 && result.coreEvents.every((e) => e.outcome.startsWith('Err')), true)
  result.refusedPath = await page.evaluate((r) => refusedConnect(r, '/v1/other'), wire(good))
  assert.match(result.refusedPath, /^WebTransportError/)
  const foreign = await browser.newPage()
  await foreign.goto(otherOrigin)
  result.refusedOrigin = await foreign.evaluate((r) => refusedConnect(r), wire(good))
  assert.match(result.refusedOrigin, /^WebTransportError/)
  check('wrong path and wrong Origin are refused at CONNECT', good.events.filter((e) => e.event === 'connect-refused').length, 2)

  // Layer 1: admission.
  const before = good.events.length
  result.admission = await page.evaluate(([a, b]) => admission(a, b), [wire(good), wire(lying)])
  const { victim, ...denials } = result.admission
  check('a valid proof gets the first snapshot', victim.type, 'snapshot')
  for (const [name, denial] of Object.entries(denials)) {
    check(`denied, nothing placed: ${name}`, { ...denial, line: typeof denial.line === 'string' }, { line: true, closed: { code: 1, reason: 'denied' }, stream: 'none', datagrams: { probe: 0, link: 0, other: 0 } })
  }
  const decisions = good.events.slice(before).filter((e) => e.event === 'admission')
  check('the Relay admitted only the victim', decisions.map((e) => e.admitted).filter(Boolean).length, 1)
  check('datagrams sent before a proof were dropped', decisions.at(-1).dropped_before_proof, 10)

  // Layer 2: the carrier.
  result.carrier = await page.evaluate((r) => carrier(r), wire(good))
  const c = result.carrier
  check('real unreliable transport', c.reliability, 'supports-unreliable')
  check('Relay-opened stream both ways', c.visitor, { kind: 1, payload: 'visitor bytes', relayGot: 'browser reply' })
  check('a third Endpoint stream is rejected, not queued', c.thirdStream.startsWith('NetworkError'), true)
  check('datagram at the browser ceiling arrives, one byte more does not', c.upstream.map((p) => p.echoed), [true, false, true])
  check('datagram at the Relay ceiling reaches the browser', c.downstream.largestReceived, c.downstream.max)
  check('unknown datagram context is dropped', c.counters.unknown, 1)
  check('drain then close 0', [c.drain.type, c.closed.code], ['drain', 0])

  // How the browser's ceiling moves with the Relay's connection ID length and address family.
  result.ceilings = {}
  for (const [name, env] of Object.entries({ 'IPv4, 8-byte CID': {}, 'IPv4, 4-byte CID': { LAB_CID: '4' }, 'IPv4, 16-byte CID': { LAB_CID: '16' }, 'IPv4, 20-byte CID': { LAB_CID: '20' }, 'IPv6, 8-byte CID': { LAB_BIND: '[::1]:0' } })) {
    result.ceilings[name] = await page.evaluate((r) => ceiling(r), wire(await startWith(env, name, 'relay', spki, origin, '{}', 'out')))
    const { atMax, over } = result.ceilings[name]
    check(`${name}: the reported ceiling is the real one`, [atMax, over], [true, false])
  }

  // Claims that need their own Relay variant.
  const variant = (name, env) => startWith(env, name, 'relay', spki, origin, '{}', 'out')
  result.floodBySendBuffer = {}
  for (const size of [256 * 1024, 1024 * 1024, 16 * 1024 * 1024]) {
    result.floodBySendBuffer[size] = await page.evaluate((r) => relayFlood(r), wire(await variant('send buffer', { LAB_SEND_BUFFER: String(size) })))
  }
  check('with a large Relay send buffer Chrome receives the whole burst', result.floodBySendBuffer[16 * 1024 * 1024].arrived, 5000)
  const credit = await variant('credit', { LAB_COUNT_CREDIT: '1' })
  await page.evaluate((r) => openOnly(r), wire(credit))
  result.creditBeforeProof = credit.events.find((e) => e.event === 'credit-before-proof').streams
  check('Chrome grants the Relay stream credit before any proof', result.creditBeforeProof > 0, true)
  result.earlyDatagrams = {
    drained: await page.evaluate((r) => earlyDatagrams(r), wire(good)),
    notDrained: await page.evaluate((r) => earlyDatagrams(r), wire(await variant('no drain', { LAB_NO_DRAIN: '1' }))),
  }
  check('undrained early datagrams are processed after admission', result.earlyDatagrams, { drained: 0, notDrained: 10 })

  // Local Network Access: the same Relay from a page Chrome does not treat as local.
  const remote = await browser.newPage()
  const messages = []
  remote.on('console', (message) => messages.push(message.text()))
  await remote.route('http://localhost/', (route) => route.fulfill({ contentType: 'text/html', body: 'synthetic' }))
  await remote.goto('http://localhost/')
  await remote.evaluate((r) => new WebTransport(`https://${r.addr}/v1/tunnel`, { serverCertificateHashes: [{ algorithm: 'sha-256', value: Uint8Array.from(atob(r.cert), (c) => c.charCodeAt(0)) }] }).ready.catch(() => {}), wire(good))
  result.localNetworkAccess = messages.map((m) => m.match(/net::\S+/)?.[0]).filter(Boolean)
  check('a page not served from a local address is blocked', result.localNetworkAccess, ['net::ERR_BLOCKED_BY_LOCAL_NETWORK_ACCESS_CHECKS.'])

  // Layer 3: the inner link.
  const pin = digestOf(peer)
  const canary = 'INNER-PLAINTEXT-CANARY-553'
  result.link = await page.evaluate(([r, o]) => link(r, o), [wire(good), { destination: peer.extra.identity, pin, canary }])
  const l = result.link.link
  check('inner link completes', l.error, undefined)
  check('inner TLS policy', [l.tls, l.alpn, l.kx], ['TLS 1.3', 'h3', 'X25519MLKEM768'])
  check('reliable exchange', l.stream_ok, true)
  check('unreliable exchange', l.datagram_ok, true)
  check('WebCrypto signed the certificate and the handshake', l.webcrypto_signatures, 2)
  check('peer saw mTLS, no SNI', peer.events.find((e) => e.event === 'link').tls, { alpn: 'h3', sni: null, kx: 'X25519MLKEM768', client_cert: true })

  result.unknownIdentity = await page.evaluate(([r, o]) => link(r, o), [wire(good), { destination: 'rw1unknown', pin, canary }])
  check('unknown destination is unavailable', result.unknownIdentity.opened, { type: 'reject', code: 'unavailable' })

  result.wrongPin = await page.evaluate(([r, o]) => link(r, o), [wire(lying), { destination: peer.extra.identity, pin, canary }])
  assert.match(result.wrongPin.link.error, /pinned identity mismatch/)
  check('a lying Relay fails the pin', impostor.events.some((e) => e.event === 'flow'), false)
  // Same Relay, same impostor, but pinned to the impostor: shows only the pin stopped it.
  result.impostorPinned = await page.evaluate(([r, o]) => link(r, o), [wire(lying), { destination: peer.extra.identity, pin: digestOf(impostor), canary }])
  check('positive control: the impostor works when it is the pinned peer', result.impostorPinned.link.stream_ok, true)

  const thief = await start('thief', 'thief', spki, peer.extra.certificate)
  const misrouting = await start('misrouting relay', 'relay', spki, origin, JSON.stringify({ [peer.extra.identity]: thief.addr }), 'out/lying')
  result.stolenCertificate = await page.evaluate(([r, o]) => link(r, o), [wire(misrouting), { destination: peer.extra.identity, pin, canary }])
  assert.match(result.stolenCertificate.link.error, /invalid signature/)
  check('the real certificate without its key fails', result.stolenCertificate.link.stream_ok, undefined)

  result.wrongCaller = await page.evaluate(([r, o]) => link(r, o), [wire(good), { destination: peer.extra.identity, pin, canary, key: 'stranger' }])
  assert.ok(result.wrongCaller.link.error)
  check('the peer refuses a caller it did not pin', peer.events.filter((e) => e.event === 'link-refused').length, 1)

  // Blindness: search every byte the Relay handled.
  await new Promise((resolve) => setTimeout(resolve, 200))
  const captures = readdirSync('out').filter((f) => f.startsWith('relay-link-') && readFileSync(`out/${f}`).length > 100_000)
  check('one Relay capture holds the link', captures.length, 1)
  check('Relay capture holds no inner plaintext', has(`out/${captures[0]}`, canary, canary.toUpperCase(), 'stream body', 'STREAM BODY', '"service"', 'notes'), [false, false, false, false, false, false])
  check('positive control: the same capture shows plaintext sent on the link context', has(`out/${captures[0]}`, 'LINK-PLAINTEXT-CONTROL'), [true])
  const probes = readdirSync('out').filter((f) => f.startsWith('relay-probe-'))
  check('positive control: the same capture path does show an unencrypted datagram', probes.some((f) => has(`out/${f}`, 'PROBE-PLAINTEXT-CONTROL')[0]), true)
  result.captureBytes = readFileSync(`out/${captures[0]}`).length
  result.events = Object.fromEntries([peer, impostor, good, lying].map((p) => [p.name, p.events]))
  console.log('PASS', result.checks.length, 'checks')
} catch (error) {
  result.failure = String(error)
  console.error(error)
  process.exitCode = 1
} finally {
  clearTimeout(deadline)
  writeFileSync('out/result.json', JSON.stringify(result, null, 2))
  children.forEach((child) => child.kill())
  servers.forEach((server) => server.close())
  await browser.close()
}
function digestOf(p) { return p.extra.digest }
