import assert from 'node:assert/strict'
import { once } from 'node:events'
import { unstable_dev } from 'wrangler'
import nacl from 'tweetnacl'
import { RendezvousMessage as R } from '../src/hbbs-rendezvous.ts'
import { IdPk, Message } from '../src/hbbs-message.ts'
import { peerAddress } from '../src/address.ts'

function checkAddress(bytes) {
  if (bytes.length === 18) {
    assert.ok(bytes[16] || bytes[17])
    return
  }
  assert.ok(bytes.length > 0 && bytes.length <= 16)
  const value = bytes.reduceRight((v, b) => v * 256n + BigInt(b), 0n)
  const tm = (value >> 17n) & 0xffffffffn
  const port = (value & 0xffffffn) - (tm & 0xffffn)
  assert.notEqual(port & 0xffffn, 0n)
  return ((value >> 49n) - tm) & 0xffffffffn
}
assert.equal(checkAddress(peerAddress('192.0.2.1')), 0x010200c0n)
assert.deepEqual([...peerAddress('2001:db8::1').slice(0, 16)], [32,1,13,184,0,0,0,0,0,0,0,0,0,0,0,1])

const root = nacl.sign.keyPair()
const b64 = bytes => Buffer.from(bytes).toString('base64')
const remote = process.env.TEST_RELAY_ORIGIN
const host = remote ? new URL(remote).hostname : 'relay.example.org'
const worker = remote ? null : await unstable_dev('src/index.ts', {
  ip: '127.0.0.1', port: 0, local: true, persist: false, logLevel: process.env.TEST_LOG ? 'log' : 'warn',
  vars: { HBBS_RELAY_URL: `wss://${host}/`, HBBS_SIGN_SK: b64(root.secretKey) },
  experimental: { disableExperimentalWarning: true, disableDevRegistry: true, watch: false },
})
const origin = remote || `http://127.0.0.1:${worker.port}`
const sockets = []
const event = async (ws, name) => {
  try {
    return (await once(ws, name, { signal: AbortSignal.timeout(12000) }))[0]
  } catch (error) {
    console.error('TIMEOUT waiting for', name, new Error().stack.split('\n').slice(1, 5).join(' | '))
    throw error
  }
}
async function open(path) {
  const ws = new WebSocket(origin.replace(/^http/, 'ws') + path)
  sockets.push(ws)
  ws.binaryType = 'arraybuffer'
  await event(ws, 'open')
  return ws
}
const send = (ws, kind, value, codec = R) => ws.send(codec.toBinary(codec.create({
  union: { oneofKind: kind, [kind]: value },
})))
async function receive(ws, kind, codec = R) {
  for (;;) {
    const { data } = await event(ws, 'message')
    if (data.byteLength === 0) continue // registration heartbeat
    const { union } = codec.fromBinary(new Uint8Array(data))
    assert.equal(union.oneofKind, kind)
    return union[kind]
  }
}

try {
  const keyResponse = await fetch(origin + '/server-key.pub')
  assert.equal(keyResponse.status, 200)
  const publicKey = Buffer.from(await keyResponse.text(), 'base64')
  assert.equal(publicKey.length, 32)
  if (!remote) assert.equal(b64(publicKey), b64(root.publicKey))
  const id = 'test-' + crypto.randomUUID()
  const identity = nacl.sign.keyPair()
  const [target, controller] = await Promise.all([open('/ws/id'), open('/ws/id')])
  send(target, 'registerPk', { id, pk: identity.publicKey, uuid: crypto.getRandomValues(new Uint8Array(16)) })
  assert.equal((await receive(target, 'registerPkResponse')).result, 0)
  async function ticket() {
    const both = Promise.all([receive(target, 'requestRelay'), receive(controller, 'relayResponse')])
    send(controller, 'punchHoleRequest', { id, version: '1.5.5' })
    const [request, response] = await both
    assert.equal(request.relayServer, host)
    assert.equal(response.relayServer, host)
    assert.equal(request.uuid, response.uuid)
    assert.match(request.uuid, /^[A-Za-z0-9_-]{1,128}$/)
    assert.equal(request.secure, true)
    checkAddress(request.socketAddr)
    const verified = IdPk.fromBinary(nacl.sign.open(response.union.pk, publicKey))
    assert.equal(verified.id, id)
    assert.deepEqual(verified.pk, identity.publicKey)
    return request.uuid
  }
  const a = await ticket(), b = await ticket()
  assert.notEqual(a, b)
  console.log('PASS: signed identity and native 1.5.5 relay address')
  const join = async (uuid, controller) => {
    const ws = await open('/ws/relay')
    send(ws, 'requestRelay', { uuid, id: controller ? id : '' })
    return ws
  }
  const [aTarget, bClient] = await Promise.all([join(a, false), join(b, true)])
  const signed = nacl.sign(IdPk.toBinary(IdPk.create({ id, pk: nacl.box.keyPair().publicKey })), identity.secretKey)
  send(aTarget, 'signedId', { id: signed }, Message)
  bClient.send(new Uint8Array())
  async function reject(uuid, fromController) {
    const extra = await join(uuid, fromController)
    assert.equal((await event(extra, 'close')).code, 1008)
  }
  await reject(a, false)
  const aClient = await join(a, true)
  assert.deepEqual((await receive(aClient, 'signedId', Message)).id, signed)
  const bTarget = await join(b, false)
  assert.equal((await event(bTarget, 'message')).data.byteLength, 0)
  console.log('PASS: simultaneous sessions, both join orders, buffered SignedId and empty frame')
  send(aClient, 'publicKey', { asymmetricValue: identity.publicKey }, Message)
  assert.deepEqual((await receive(aTarget, 'publicKey', Message)).asymmetricValue, identity.publicKey)
  send(aTarget, 'hash', { salt: 'test', challenge: 'example' }, Message)
  assert.equal((await receive(aClient, 'hash', Message)).challenge, 'example')
  await reject(a, true)
  await reject(crypto.randomUUID(), false)
  const closed = event(aTarget, 'close')
  aClient.close()
  await closed
  bTarget.send(Uint8Array.of(4, 2))
  assert.deepEqual(new Uint8Array((await event(bClient, 'message')).data), Uint8Array.of(4, 2))
  console.log('PASS: bidirectional frames through Hash, duplicate/unknown ticket rejection, isolated close')
  const lost = event(target, 'close')
  target.close()
  await lost
  const replaced = await open('/ws/id')
  const fresh = Promise.all([receive(replaced, 'registerPkResponse').then(() => receive(replaced, 'requestRelay')), receive(controller, 'relayResponse')])
  send(controller, 'punchHoleRequest', { id, version: '1.5.5' })
  await new Promise(resolve => setTimeout(resolve, 350))
  send(replaced, 'registerPk', { id, pk: identity.publicKey })
  const [req, res] = await fresh
  assert.equal(req.uuid, res.uuid)
  console.log('PASS: registration recovers during a pending punch request')
  // WebRTC negotiation: offer -> peer, answer -> controller, trickle ICE, relay fallback.
  const endpoint = (type, fingerprint) => 'webrtc://' + Buffer.from(JSON.stringify({
    type, sdp: `v=0\r\na=fingerprint:sha-256 ${fingerprint}\r\n`, ...(type === 'offer' ? { ice_policy: 'all' } : {}),
  })).toString('base64')
  const offer = endpoint('offer', 'AA:BB'), answer = endpoint('answer', 'CC:DD')
  const client = await open('/ws/id')
  const hole = receive(replaced, 'punchHole')
  send(client, 'punchHoleRequest', { id, version: '1.5.5', forceRelay: true, webrtcSdpOffer: offer })
  const ph = await hole
  assert.equal(ph.webrtcSdpOffer, offer)
  assert.equal(ph.relayServer, host)
  assert.equal(ph.forceRelay, false)
  checkAddress(ph.socketAddr)
  const side = await open('/ws/id')
  const session = 'peer-' + crypto.randomUUID()
  const replied = receive(client, 'relayResponse')
  send(side, 'relayResponse', { uuid: session, relayServer: host, version: '1.5.5', webrtcSdpAnswer: answer, socketAddr: ph.socketAddr, union: { oneofKind: 'id', id } })
  const rr = await replied
  assert.equal(rr.uuid, session)
  assert.equal(rr.relayServer, host)
  assert.equal(rr.webrtcSdpAnswer, answer)
  const signedPk = IdPk.fromBinary(nacl.sign.open(rr.union.pk, publicKey))
  assert.equal(signedPk.id, id)
  assert.deepEqual(signedPk.pk, identity.publicKey)
  const toClient = receive(client, 'iceCandidate')
  send(side, 'iceCandidate', { socketAddr: ph.socketAddr, sessionKey: 'sha-256 CC:DD', candidate: '{"candidate":"peer"}' })
  assert.equal((await toClient).candidate, '{"candidate":"peer"}')
  const toPeer = receive(replaced, 'iceCandidate')
  send(client, 'iceCandidate', { id, sessionKey: 'sha-256 AA:BB', candidate: '{"candidate":"client"}' })
  assert.equal((await toPeer).candidate, '{"candidate":"client"}')
  const unexpected = (ws, ms = 500) => new Promise((resolve, reject) => {
    const timer = setTimeout(() => { ws.removeEventListener('message', onMessage); reject(new Error('no message')) }, ms)
    const onMessage = ev => { if (ev.data.byteLength === 0) return; clearTimeout(timer); resolve(ev) }
    ws.addEventListener('message', onMessage)
  })
  const quiet = [client, replaced].map(ws => unexpected(ws).then(() => null, error => error))
  const stranger = await open('/ws/id')
  const forged = Uint8Array.from(ph.socketAddr)
  forged[0] ^= 1
  send(side, 'relayResponse', { uuid: 'peer-duplicate', relayServer: host, webrtcSdpAnswer: answer, socketAddr: ph.socketAddr, union: { oneofKind: 'id', id } })
  send(client, 'iceCandidate', { id: 'someone-else', sessionKey: 'x', candidate: 'c' })
  send(stranger, 'iceCandidate', { socketAddr: forged, sessionKey: 'x', candidate: 'c' })
  for (const result of await Promise.all(quiet)) assert.equal(result?.message, 'no message')
  const [fallbackTarget, fallbackClient] = await Promise.all([join(session, false), join(session, true)])
  fallbackTarget.send(Uint8Array.of(7))
  assert.deepEqual(new Uint8Array((await event(fallbackClient, 'message')).data), Uint8Array.of(7))
  console.log('PASS: WebRTC offer/answer, trickle ICE both ways, forged/duplicate rejection, relay fallback ticket')
  if (process.env.TEST_KEEPALIVE) {
    const started = Date.now()
    while (Date.now() - started < 275000) {
      const [beat] = await once(replaced, 'message', { signal: AbortSignal.timeout(45000) })
      assert.equal(beat.data.byteLength, 0)
      replaced.send(beat.data)
      console.log('heartbeat echoed at', Math.round((Date.now() - started) / 1000), 's')
    }
    const next = await open('/ws/id')
    const received = Promise.all([receive(replaced, 'requestRelay'), receive(next, 'relayResponse')])
    send(next, 'punchHoleRequest', { id, version: '1.5.5' })
    const [ask, reply] = await received
    assert.equal(ask.uuid, reply.uuid)
    console.log('PASS: initial registration still routable after the 270 s client deadline')
  }
} finally {
  for (const socket of sockets) socket.close()
  if (worker) await worker.stop()
}
