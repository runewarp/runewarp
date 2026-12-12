// PROTOTYPE for #553, throwaway. A browser Endpoint on the current Tunnel framing.
const text = new TextEncoder()
const b64 = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes)))
const unb64 = (string) => Uint8Array.from(atob(string), (c) => c.charCodeAt(0))
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms))
const within = (promise, ms) => Promise.race([promise, sleep(ms).then(() => 'timeout')])
const ECDSA = { name: 'ECDSA', hash: 'SHA-256' }
const PROBE = 1, LINK = 2
let identity, stranger

async function newKey() {
  const { privateKey, publicKey } = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify'])
  return { privateKey, spki: new Uint8Array(await crypto.subtle.exportKey('spki', publicKey)) }
}

async function setup() {
  identity = await newKey()
  stranger = await newKey()
  const refused = await crypto.subtle.exportKey('pkcs8', identity.privateKey).then(() => 'exported', (e) => e.name)
  return { spki: b64(identity.spki), privateKeyExport: refused }
}

class Tunnel {
  static async open(relay, path = '/v1/tunnel') {
    const tunnel = new Tunnel()
    tunnel.relay = relay
    tunnel.wt = new WebTransport(`https://${relay.addr}${path}`, {
      requireUnreliable: true,
      serverCertificateHashes: [{ algorithm: 'sha-256', value: unb64(relay.cert) }],
    })
    tunnel.wt.closed.catch(() => {})
    await tunnel.wt.ready
    tunnel.writer = (tunnel.wt.datagrams.writable ?? tunnel.wt.datagrams.createWritable()).getWriter()
    tunnel.datagrams = { probe: 0, link: 0, other: 0 }
    tunnel.onLink = () => {}
    tunnel.readDatagrams()
    tunnel.incoming = tunnel.wt.incomingBidirectionalStreams.getReader()
    const control = await tunnel.wt.createBidirectionalStream()
    tunnel.control = control.writable.getWriter()
    await tunnel.control.write(new Uint8Array([0])) // kind 0x00, Tunnel control
    tunnel.lines = tunnel.readLines(control.readable.getReader())
    return tunnel
  }
  async readDatagrams() {
    const reader = this.wt.datagrams.readable.getReader()
    try {
      for (;;) {
        const { value, done } = await reader.read()
        if (done) return
        if (value[0] === LINK) { this.datagrams.link++; this.onLink(value.subarray(1)) }
        else if (value[0] === PROBE) { this.datagrams.probe++; this.largestProbe = Math.max(this.largestProbe ?? 0, value.length) }
        else this.datagrams.other++
      }
    } catch {}
  }
  async *readLines(reader) {
    let buffer = ''
    for (;;) {
      const { value, done } = await reader.read()
      if (done) return
      buffer += new TextDecoder().decode(value)
      for (let end; (end = buffer.indexOf('\n')) >= 0; buffer = buffer.slice(end + 1)) yield JSON.parse(buffer.slice(0, end))
    }
  }
  send(message) { return this.control.write(text.encode(JSON.stringify(message) + '\n')) }
  async line() { const { value, done } = await this.lines.next(); return done ? 'ended' : value }
  async ask(message) { await this.send(message); return this.line() }
  async proof({ role = 'endpoint', authority = this.relay.addr, key = identity } = {}) {
    const exporter = await this.wt.exportKeyingMaterial(text.encode('rw553'), new Uint8Array(0), 32)
    const message = `runewarp-lab-553 endpoint proof v1\n${role}\n${authority}/v1/tunnel\n${location.origin}\n${b64(exporter)}`
    return b64(await crypto.subtle.sign(ECDSA, key.privateKey, text.encode(message)))
  }
  // What a denied session got from the Relay. It must be nothing but the close.
  async denied() {
    const line = await within(this.line().catch((e) => `error ${e.source ?? e.name}`), 8000)
    const closed = await within(this.wt.closed.then((i) => ({ code: i.closeCode, reason: i.reason }), (e) => String(e)), 3000)
    const stream = await within(this.incoming.read().then((r) => (r.done ? 'none' : 'STREAM'), () => 'none'), 500)
    return { line, closed, stream, datagrams: { ...this.datagrams } }
  }
}

async function echoes(t, size) {
  const payload = new Uint8Array(size).fill(101)
  payload[0] = PROBE
  const before = t.datagrams.probe
  const write = await within(t.writer.write(payload).then(() => 'resolved', (e) => e.name), 1000)
  await sleep(250)
  return { size, write, echoed: t.datagrams.probe > before }
}

async function ceiling(relay) {
  const t = await Tunnel.open(relay)
  await t.ask({ type: 'proof', signature: await t.proof() })
  const max = t.wt.datagrams.maxDatagramSize
  const out = { reported: max, atMax: (await echoes(t, max)).echoed, over: (await echoes(t, max + 1)).echoed }
  t.wt.close()
  return out
}

async function openOnly(relay) {
  const t = await Tunnel.open(relay)
  await within(t.wt.closed.catch(() => {}), 3000)
}

// Ten datagrams, then a valid proof: what does the Relay process after admission?
async function earlyDatagrams(relay) {
  const t = await Tunnel.open(relay)
  for (let i = 0; i < 10; i++) await t.writer.write(new Uint8Array([PROBE, 1, 2]))
  await sleep(200)
  await t.ask({ type: 'proof', signature: await t.proof() })
  await sleep(100)
  const { probes } = await t.ask({ type: 'lab-counters' })
  t.wt.close()
  return probes
}

async function relayFlood(relay) {
  const t = await Tunnel.open(relay)
  await t.ask({ type: 'proof', signature: await t.proof() })
  const { sent } = await t.ask({ type: 'lab-flood', count: 5000 })
  await sleep(700)
  t.wt.close()
  return { sent, arrived: t.datagrams.probe }
}

async function refusedConnect(relay, path) {
  return Tunnel.open(relay, path).then(() => 'OPENED', (e) => `${e.name}: ${e.message}`)
}

async function admission(relay, otherRelay) {
  const out = {}
  const attempt = async (name, signature) => {
    const tunnel = await Tunnel.open(relay)
    await tunnel.send({ type: 'proof', signature: await signature(tunnel) })
    out[name] = await tunnel.denied()
  }
  await attempt('random signature', () => b64(crypto.getRandomValues(new Uint8Array(64))))
  await attempt('key that is not enrolled', (t) => t.proof({ key: stranger }))
  await attempt('proof for another role', (t) => t.proof({ role: 'relay' }))
  await attempt('proof naming another Relay', (t) => t.proof({ authority: otherRelay.addr }))
  // Captured while the victim session stays open and admitted: only the session differs.
  const victim = await Tunnel.open(relay)
  const captured = await victim.proof()
  out.victim = await victim.ask({ type: 'proof', signature: captured })
  await attempt('proof replayed from another session', () => captured)
  victim.wt.close()
  // A hostile Relay forwards what the browser sent it.
  const hostile = await Tunnel.open(otherRelay)
  const forwarded = await hostile.proof({ authority: relay.addr })
  await attempt('proof forwarded by another Relay', () => forwarded)
  hostile.wt.close()
  // No proof at all, but datagrams for both contexts.
  const silent = await Tunnel.open(relay)
  for (let i = 0; i < 10; i++) await silent.writer.write(new Uint8Array([i % 2 ? PROBE : LINK, 101, 1, 2, 3]))
  out['no proof'] = await silent.denied()
  return out
}

async function carrier(relay) {
  const out = {}
  const t = await Tunnel.open(relay)
  out.reliability = t.wt.reliability
  out.maxDatagramSizeAtOpen = t.wt.datagrams.maxDatagramSize
  out.first = await t.ask({ type: 'proof', signature: await t.proof() })

  // A Relay-opened stream, as for a Visitor.
  await t.send({ type: 'lab-visitor' })
  const visitor = (await t.incoming.read()).value
  const bytes = new Uint8Array(await new Response(visitor.readable).arrayBuffer())
  const writer = visitor.writable.getWriter()
  await writer.write(text.encode('browser reply'))
  await writer.close()
  out.visitor = { kind: bytes[0], payload: new TextDecoder().decode(bytes.subarray(1)), relayGot: (await t.line()).reply }

  // An unknown kind is reset.
  await t.send({ type: 'lab-unknown-kind' })
  const unknown = (await t.incoming.read()).value
  await unknown.writable.abort(new WebTransportError({ message: 'kind', streamErrorCode: 0 }))
  await unknown.readable.cancel()
  out.unknownKind = (await t.line()).outcome

  // The Relay grants two Endpoint streams: CONNECT and control. A third must wait.
  const third = t.wt.createBidirectionalStream().then(() => 'OPENED', (e) => `${e.name}: ${e.message}`)
  out.thirdStream = await within(third, 500)

  // Stream backpressure against a Relay that does not read.
  await t.send({ type: 'lab-stall' })
  const stalled = (await t.incoming.read()).value.writable.getWriter()
  let written = 0
  const chunk = new Uint8Array(64 * 1024)
  while (written < 4 << 20) {
    if ((await within(stalled.ready.then(() => 'ready'), 300)) === 'timeout') break
    stalled.write(chunk).catch(() => {})
    written += chunk.length
  }
  out.streamStall = { writtenBeforeStall: written }
  await stalled.close()
  out.streamStall.relayRead = (await t.line()).total

  await t.writer.write(text.encode('\x01' + 'PROBE-PLAINTEXT-CONTROL'))

  // Datagram ceilings, browser to Relay: echo at the limit, silence above it.
  const max = t.wt.datagrams.maxDatagramSize
  out.upstream = [await echoes(t, max), await echoes(t, max + 1), await echoes(t, max)]
  // Relay to browser.
  t.largestProbe = 0
  out.downstream = await t.ask({ type: 'lab-sizes' })
  await sleep(250)
  out.downstream.largestReceived = t.largestProbe

  // Datagram overload, both write styles. Count what reaches the Relay.
  const flood = async (wait) => {
    const { probes } = await t.ask({ type: 'lab-counters' })
    const payload = new Uint8Array(1000)
    payload[0] = PROBE
    const started = performance.now()
    let last
    for (let i = 0; i < 5000; i++) { if (wait) await t.writer.ready; last = t.writer.write(payload) }
    const desiredSize = t.writer.desiredSize
    await last
    const ms = Math.round(performance.now() - started)
    await sleep(500)
    return { sent: 5000, desiredSize, ms, arrived: (await t.ask({ type: 'lab-counters' })).probes - probes }
  }
  out.floodWithoutReady = await flood(false)
  out.floodWithReady = await flood(true)
  const before = t.datagrams.probe
  const { sent } = await t.ask({ type: 'lab-flood', count: 5000 })
  await sleep(500)
  out.floodFromRelay = { sent, arrived: t.datagrams.probe - before }
  out.maxDatagramSizeAfterTraffic = t.wt.datagrams.maxDatagramSize
  await t.writer.write(new Uint8Array([99, 1, 2, 3])) // unknown context
  await sleep(100)
  out.counters = await t.ask({ type: 'lab-counters' })
  out.drain = await t.ask({ type: 'withdraw' })
  t.wt.close({ closeCode: 0, reason: 'drained' })
  out.closed = await t.wt.closed.then((i) => ({ code: i.closeCode, reason: i.reason }))
  return out
}

let wasm
async function loadLink() {
  if (wasm) return
  const started = performance.now()
  const go = new Go()
  const ready = new Promise((resolve) => (globalThis.linkReady = resolve))
  const { instance } = await WebAssembly.instantiateStreaming(fetch('link.wasm'), go.importObject)
  go.run(instance)
  await ready
  wasm = Math.round(performance.now() - started)
}

async function link(relay, { destination, pin, canary, key = 'identity', bulk = 256 * 1024 }) {
  await loadLink()
  const t = await Tunnel.open(relay)
  const first = await t.ask({ type: 'proof', signature: await t.proof() })
  const opened = await t.ask({ type: 'open', identity: destination })
  const out = { admitted: first.type, opened, wasmLoadMs: wasm }
  if (opened.type !== 'accept') { t.wt.close(); return out }
  const max = t.wt.datagrams.maxDatagramSize
  out.browserCeiling = max
  const { privateKey, spki } = { identity, stranger }[key]
  let tooBig = 0
  const inner = linkOpen({
    pin, spki, canary, bulk, packetSize: max - 1,
    sign: async (message) => new Uint8Array(await crypto.subtle.sign(ECDSA, privateKey, message)),
    send: (packet) => {
      if (packet.length + 1 > t.wt.datagrams.maxDatagramSize) { tooBig++; return }
      const datagram = new Uint8Array(packet.length + 1)
      datagram[0] = LINK
      datagram.set(packet, 1)
      t.writer.write(datagram).catch(() => {})
    },
  })
  t.onLink = (packet) => inner.receive(packet)
  out.link = JSON.parse(await inner.run)
  out.link.dropped_too_big = tooBig
  // Positive control for the link capture: plaintext on the link context, after the link ended.
  await t.writer.write(text.encode('\x02LINK-PLAINTEXT-CONTROL'))
  await sleep(100)
  out.relay = await t.ask({ type: 'lab-counters' })
  out.drain = await t.ask({ type: 'withdraw' })
  t.wt.close({ closeCode: 0, reason: 'drained' })
  return out
}
