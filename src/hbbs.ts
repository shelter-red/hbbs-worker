import { DurableObject } from 'cloudflare:workers'
import * as rendezvous from './hbbs-rendezvous'
import { IdPk } from './hbbs-rendezvous'
import nacl from 'tweetnacl'
import { relay } from './relay'
import { peerAddress } from './address'

export type Config = Env & { HBBS_RELAY_URL?: string; HBBS_SIGN_SK?: string }

const HEARTBEAT_MS = 30_000
const ROUTE_MS = 30_000
const MAX_SIGNAL = 16 * 1024
const RELAY_UUID = /^[A-Za-z0-9_-]{1,128}$/

export function signingKey(env: Config) {
  if (!env.HBBS_SIGN_SK) return undefined
  const raw = Uint8Array.from(atob(env.HBBS_SIGN_SK), c => c.charCodeAt(0))
  if (raw.length !== nacl.sign.secretKeyLength) throw new Error('Invalid signing key size')
  const keys = nacl.sign.keyPair.fromSeed(raw.slice(0, nacl.sign.seedLength))
  if (!nacl.verify(keys.secretKey, raw)) throw new Error('Invalid signing key pair')
  return keys
}

type Registration = { id: string; pk: Uint8Array; socket: WebSocket }
type Punch = { key: string; target: string; expires: number; answered: boolean }
type Route = Punch & { socket: WebSocket }

// RustDesk 1.5.5 validates the host against its configured relay BEFORE
// converting it to wss://host/ws/relay. A URL with a session suffix fails.
export function relayHost(value: string) {
  const url = new URL(value.includes('://') ? value : `wss://${value}`)
  if (!['ws:', 'wss:'].includes(url.protocol) || url.username || url.password || url.pathname !== '/' || url.search || url.hash) {
    throw new Error('HBBS_RELAY_URL must be a WebSocket origin')
  }
  return url.hostname
}

// A native WebRTC offer is a base64 JSON envelope. Any well-formed offer is
// relayed: the offerer only sends one when it wants a direct path.
export function validOffer(endpoint: string) {
  if (!endpoint || endpoint.length > MAX_SIGNAL || !endpoint.startsWith('webrtc://')) return false
  try {
    const envelope = JSON.parse(atob(endpoint.slice('webrtc://'.length)))
    return envelope?.type === 'offer' && typeof envelope.sdp === 'string' && envelope.sdp.length > 0
  } catch {
    return false
  }
}

const routeKey = (bytes: Uint8Array) => Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('')

export class Hbbs extends DurableObject<Config> {
  private sessions = new Map<string, Registration>()
  private pending = new Map<string, Set<() => void>>()
  private routes = new Map<string, Route>()

  constructor(ctx: DurableObjectState, env: Config) {
    super(ctx, env)
    for (const socket of ctx.getWebSockets()) {
      const meta = socket.deserializeAttachment()
      if (socket.readyState !== 1) continue
      if (meta?.id) this.sessions.set(meta.id, { ...meta, socket })
      if (meta?.punch && meta.punch.expires > Date.now()) this.routes.set(meta.punch.key, { ...meta.punch, socket })
    }
  }

  private async waitForRegistration(id: string) {
    // A registration socket can be between disconnect and reconnect. Wake
    // immediately on register, before the native client's first 3 s retry.
    const waiting = this.pending.get(id) ?? new Set<() => void>()
    this.pending.set(id, waiting)
    await new Promise<void>(resolve => {
      const done = () => {
        clearTimeout(timer)
        waiting.delete(done)
        if (!waiting.size) this.pending.delete(id)
        resolve()
      }
      const timer = setTimeout(done, 2400)
      waiting.add(done)
    })
  }

  async fetch(req: Request) {
    if (req.headers.get('Upgrade')?.toLowerCase() !== 'websocket') return new Response(null, { status: 426 })
    const [client, server] = Object.values(new WebSocketPair())
    this.ctx.acceptWebSocket(server)
    server.serializeAttachment({ ip: req.headers.get('CF-Connecting-IP') || '0.0.0.0' })
    return new Response(null, { status: 101, webSocket: client })
  }

  // start_tcp expects an empty binary message from HBBS and echoes it.
  // An alarm survives DO hibernation. Never send heartbeats to one-shot
  // controller/online-query sockets: they are awaiting a protobuf response.
  async alarm() {
    let sent = 0
    for (const { socket } of this.sessions.values()) {
      if (socket.readyState !== 1) continue
      const meta = socket.deserializeAttachment()
      if (!meta?.id) continue
      if ((meta.missed ?? 0) >= 2) {
        socket.close(1001, 'heartbeat timeout')
        continue
      }
      socket.serializeAttachment({ ...meta, missed: (meta.missed ?? 0) + 1 })
      socket.send(new ArrayBuffer(0))
      sent++
    }
    if (sent) await this.ctx.storage.setAlarm(Date.now() + HEARTBEAT_MS)
  }

  async webSocketMessage(ws: WebSocket, message: string | ArrayBuffer) {
    if (typeof message === 'string') return ws.close(1003, 'binary messages required')
    if (message.byteLength === 0) {
      const meta = ws.deserializeAttachment()
      if (meta?.id && meta.missed) {
        ws.serializeAttachment({ ...meta, missed: 0 })
        console.log('registration heartbeat acknowledged')
      }
      return
    }
    let msg: rendezvous.RendezvousMessage
    try {
      msg = rendezvous.RendezvousMessage.fromBinary(new Uint8Array(message))
    } catch {
      return ws.close(1002, 'invalid rendezvous message')
    }
    switch (msg.union.oneofKind) {
      case 'registerPk': return this.handleRegisterPk(msg.union.registerPk, ws)
      case 'onlineRequest': return this.handleOnlineRequest(msg.union.onlineRequest, ws)
      case 'punchHoleRequest': return this.handlePunchHoleRequest(msg.union.punchHoleRequest, ws)
      case 'relayResponse': return this.handleRelayResponse(msg.union.relayResponse)
      case 'iceCandidate': return this.handleIceCandidate(msg.union.iceCandidate, ws)
    }
  }

  webSocketClose(ws: WebSocket, code = 1006) {
    const id = ws.deserializeAttachment()?.id
    if (id && this.sessions.get(id)?.socket === ws) {
      this.sessions.delete(id)
      console.log(`registration closed; code=${code}`)
    }
    for (const [key, route] of this.routes) if (route.socket === ws) this.routes.delete(key)
    if (ws.readyState < 3) ws.close(1000, 'closed')
  }

  webSocketError(ws: WebSocket) {
    this.webSocketClose(ws)
  }

  private send(socket: WebSocket, union: rendezvous.RendezvousMessage['union']) {
    if (socket.readyState === 1) socket.send(rendezvous.RendezvousMessage.toBinary({ union }))
  }

  private async handleRegisterPk({ id, pk }: rendezvous.RegisterPk, socket: WebSocket) {
    if (!id || id.length > 128 || pk.length !== nacl.sign.publicKeyLength) return socket.close(1008, 'invalid registration')
    const prev = socket.deserializeAttachment()?.id
    if (prev && prev !== id && this.sessions.get(prev)?.socket === socket) this.sessions.delete(prev)
    const old = this.sessions.get(id)?.socket
    if (old && old !== socket) old.serializeAttachment(null)
    socket.serializeAttachment({ id, pk, missed: 0, ip: socket.deserializeAttachment()?.ip })
    console.log(`registered; replaced=${!!old}`)
    this.sessions.set(id, { id, pk, socket })
    this.send(socket, {
      oneofKind: 'registerPkResponse',
      registerPkResponse: rendezvous.RegisterPkResponse.create({ result: 0, keepAlive: 180 }),
    })
    this.pending.get(id)?.forEach(wake => wake())
    if (await this.ctx.storage.getAlarm() === null) await this.ctx.storage.setAlarm(Date.now() + HEARTBEAT_MS)
  }

  private handleOnlineRequest(req: rendezvous.OnlineRequest, socket: WebSocket) {
    if (!req.id) return
    const states = new Uint8Array(Math.ceil(req.peers.length / 8))
    req.peers.forEach((id, i) => {
      if (this.sessions.get(id)?.socket.readyState === 1) states[i >> 3] |= 1 << (7 - i % 8)
    })
    this.send(socket, { oneofKind: 'onlineResponse', onlineResponse: rendezvous.OnlineResponse.create({ states }) })
  }

  private async handlePunchHoleRequest(req: rendezvous.PunchHoleRequest, socket: WebSocket) {
    const fail = (otherFailure: string) => this.send(socket, {
      oneofKind: 'punchHoleResponse', punchHoleResponse: rendezvous.PunchHoleResponse.create({ otherFailure }),
    })
    const id = req.id
    if (!id || id.length > 128) return fail('invalid target')
    if (this.sessions.get(id)?.socket.readyState !== 1) await this.waitForRegistration(id)
    if (socket.readyState !== 1) return
    const target = this.sessions.get(id)
    if (!target || target.socket.readyState !== 1) {
      console.log('target offline after reconnect grace')
      return fail('target not online')
    }
    const current = this.sessions.get(id)
    if (!current || current.socket.readyState !== 1 || !nacl.verify(current.pk, target.pk)) return fail('target reconnected; retry')
    const meta = socket.deserializeAttachment()
    let relayServer: string, keys: ReturnType<typeof signingKey>
    try {
      relayServer = relayHost(this.env.HBBS_RELAY_URL || 'ws://localhost')
      keys = signingKey(this.env)
    } catch {
      console.error('relay setup failed; check relay origin and signing key')
      return fail('relay setup failed')
    }
    const socketAddr = peerAddress(meta?.ip || '0.0.0.0')
    // The peer signs its identity for a WebRTC session, so the server must be
    // able to vouch for that identity. Without a signing key stay on relay.
    if (keys && !meta?.id && validOffer(req.webrtcSdpOffer)) {
      const punch: Punch = { key: routeKey(socketAddr), target: id, expires: Date.now() + ROUTE_MS, answered: false }
      socket.serializeAttachment({ ip: meta?.ip, punch })
      this.routes.set(punch.key, { ...punch, socket })
      console.log(`webrtc offer routed; bytes=${req.webrtcSdpOffer.length}`)
      // Under WebSocket the controller's force_relay is transport-forced, not a
      // policy. Tell the peer so, so it answers with full ICE whatever the
      // offer's envelope declares.
      return this.send(current.socket, {
        oneofKind: 'punchHole',
        punchHole: rendezvous.PunchHole.create({
          socketAddr, relayServer, natType: req.natType, forceRelay: false, webrtcSdpOffer: req.webrtcSdpOffer,
        }),
      })
    }
    if (req.webrtcSdpOffer) {
      console.log(`webrtc offer ignored; valid=${validOffer(req.webrtcSdpOffer)} signed=${!!keys} registeredSocket=${!!meta?.id} bytes=${req.webrtcSdpOffer.length}`)
    }
    let uuid: string
    try {
      const signedPk = keys && nacl.sign(IdPk.toBinary(IdPk.create({ id, pk: target.pk })), keys.secretKey)
      uuid = await relay(this.env).issue(id)
      console.log(`relay ${uuid.slice(0, 8)} requested; signed=${!!signedPk}`)
      this.send(current.socket, {
        oneofKind: 'requestRelay',
        requestRelay: rendezvous.RequestRelay.create({ id, uuid, relayServer, socketAddr, secure: !!signedPk }),
      })
      this.send(socket, {
        oneofKind: 'relayResponse',
        relayResponse: rendezvous.RelayResponse.create({
          uuid, relayServer,
          union: signedPk ? { oneofKind: 'pk', pk: signedPk } : { oneofKind: undefined },
        }),
      })
    } catch {
      console.error('relay setup failed; check HBBR binding')
      return fail('relay setup failed')
    }
  }

  // The peer answers a WebRTC offer on its own connection and names the relay
  // session it will open for the fallback. Only the holder of the route key
  // the server minted for this negotiation can answer it.
  private async handleRelayResponse(rr: rendezvous.RelayResponse) {
    if (!rr.uuid && !rr.socketAddr.length) {
      console.log('controlled peer acknowledged relay')
      return
    }
    if (!RELAY_UUID.test(rr.uuid) || rr.webrtcSdpAnswer.length > MAX_SIGNAL || !rr.webrtcSdpAnswer.startsWith('webrtc://')) return
    const route = this.routes.get(routeKey(rr.socketAddr))
    const answered = rr.union.oneofKind === 'id' ? rr.union.id : ''
    if (!route || route.answered || route.expires <= Date.now() || route.socket.readyState !== 1 || answered !== route.target) return
    const target = this.sessions.get(route.target)
    let keys: ReturnType<typeof signingKey>
    try {
      keys = signingKey(this.env)
    } catch {
      return
    }
    if (!target || target.socket.readyState !== 1 || !keys) return
    try {
      const signedPk = nacl.sign(IdPk.toBinary(IdPk.create({ id: route.target, pk: target.pk })), keys.secretKey)
      await relay(this.env).issue(route.target, rr.uuid)
      route.answered = true
      const meta = route.socket.deserializeAttachment()
      route.socket.serializeAttachment({ ...meta, punch: { key: route.key, target: route.target, expires: route.expires, answered: true } })
      console.log('webrtc answer routed; relay fallback armed')
      this.send(route.socket, {
        oneofKind: 'relayResponse',
        relayResponse: rendezvous.RelayResponse.create({
          uuid: rr.uuid, relayServer: relayHost(this.env.HBBS_RELAY_URL || 'ws://localhost'), version: rr.version,
          union: { oneofKind: 'pk', pk: signedPk }, webrtcSdpAnswer: rr.webrtcSdpAnswer,
        }),
      })
    } catch {
      console.error('webrtc answer dropped; relay origin, signing key or duplicate relay session')
    }
  }

  // Trickle ICE. A controller reaches only the peer of its own negotiation;
  // the peer's candidates reach the controller through the route key.
  private handleIceCandidate(ice: rendezvous.IceCandidate, ws: WebSocket) {
    if (ice.candidate.length > 2048 || ice.sessionKey.length > 256) return
    const meta = ws.deserializeAttachment()
    if (meta?.punch) {
      if (ice.id && ice.id !== meta.punch.target) return
      const target = this.sessions.get(meta.punch.target)
      if (target?.socket.readyState === 1) {
        this.send(target.socket, {
          oneofKind: 'iceCandidate',
          iceCandidate: rendezvous.IceCandidate.create({ id: meta.punch.target, sessionKey: ice.sessionKey, candidate: ice.candidate }),
        })
      }
      return
    }
    const route = this.routes.get(routeKey(ice.socketAddr))
    if (route && route.expires > Date.now() && route.socket.readyState === 1) {
      this.send(route.socket, {
        oneofKind: 'iceCandidate',
        iceCandidate: rendezvous.IceCandidate.create({ sessionKey: ice.sessionKey, candidate: ice.candidate }),
      })
    }
  }
}
