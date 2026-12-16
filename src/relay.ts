import { DurableObject } from 'cloudflare:workers'
import { RendezvousMessage } from './hbbs-rendezvous'

// Native RustDesk resolves the configured domain to /ws/relay. The session
// identifier is not available until the first binary RequestRelay frame.
export function relay(env: Env) {
  return env.HBBR.get(env.HBBR.idFromName('relay'))
}

type Role = 'controller' | 'controlled'
type Half = { uuid: string; role: Role; paired: boolean; pending: ArrayBuffer[] }
const JOIN_MS = 60_000

export class Hbbr extends DurableObject<Env> {
  private waiting = new Map<string, WebSocket>()
  private peers = new Map<WebSocket, WebSocket>()
  private sql: SqlStorage

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env)
    this.sql = ctx.storage.sql
    this.sql.exec('CREATE TABLE IF NOT EXISTS tickets (uuid TEXT PRIMARY KEY, target TEXT, expires INTEGER)')
    // Only paired sockets can be restored as peers. Never let an orphan
    // from a closed connection join another session.
    const restored = new Map<string, WebSocket>()
    for (const ws of ctx.getWebSockets()) {
      const half: Half | null = ws.deserializeAttachment()
      if (!half?.uuid || ws.readyState !== 1) continue
      if (!half.paired) this.waiting.set(half.uuid, ws)
      else {
        const other = restored.get(half.uuid)
        if (other) {
          this.link(ws, other)
          restored.delete(half.uuid)
        } else restored.set(half.uuid, ws)
      }
    }
    for (const ws of restored.values()) ws.close(1000, 'peer disconnected')
  }

  // Internal RPC only. Short-lived, single-use tickets prevent /ws/relay
  // from serving as an unrestricted, client-selected WebSocket bridge.
  // A duplicate session id throws on the primary key and is dropped by the caller.
  async issue(target: string, uuid = crypto.randomUUID()) {
    if (!/^[A-Za-z0-9_-]{1,128}$/.test(uuid) || !target || target.length > 128) throw new Error('Invalid relay ticket')
    const expires = Date.now() + JOIN_MS
    this.sql.exec('INSERT INTO tickets VALUES (?, ?, ?)', uuid, target, expires)
    await this.scheduleCleanup(expires)
    return uuid
  }

  private async scheduleCleanup(deadline: number) {
    const next = await this.ctx.storage.getAlarm()
    if (next === null || next > deadline) await this.ctx.storage.setAlarm(deadline)
  }

  async alarm() {
    const now = Date.now()
    this.sql.exec('DELETE FROM tickets WHERE expires <= ?', now)
    let next = Infinity
    for (const ws of this.ctx.getWebSockets()) {
      const meta = ws.deserializeAttachment()
      if (meta?.paired || ws.readyState !== 1) continue
      if (meta?.expires > now) next = Math.min(next, meta.expires)
      else ws.close(1008, 'relay join timed out')
    }
    const row = this.sql.exec('SELECT min(expires) AS deadline FROM tickets').one()
    if (typeof row.deadline === 'number') next = Math.min(next, row.deadline)
    if (Number.isFinite(next)) await this.ctx.storage.setAlarm(next)
  }

  async fetch(req: Request) {
    if (req.headers.get('Upgrade')?.toLowerCase() !== 'websocket') return new Response(null, { status: 426 })
    const [client, server] = Object.values(new WebSocketPair())
    this.ctx.acceptWebSocket(server)
    const expires = Date.now() + JOIN_MS
    server.serializeAttachment({ expires })
    await this.scheduleCleanup(expires)
    return new Response(null, { status: 101, webSocket: client })
  }

  private link(a: WebSocket, b: WebSocket) {
    this.peers.set(a, b)
    this.peers.set(b, a)
  }

  webSocketMessage(ws: WebSocket, frame: string | ArrayBuffer) {
    const peer = this.peers.get(ws)
    if (peer) {
      if (peer.readyState === 1) peer.send(frame)
      else ws.close(1000, 'peer disconnected')
      return
    }
    if (ws.readyState !== 1) return
    const meta = ws.deserializeAttachment()
    if (typeof frame === 'string' || meta?.paired || meta?.expires <= Date.now()) {
      return ws.close(1008, 'invalid relay state')
    }
    if (meta?.uuid) {
      // SignedId (or the controller's empty frame) can precede the other
      // socket. Keep it across hibernation, below the 2048-byte attachment cap.
      const half: Half = meta
      if (half.pending.length >= 8 || half.pending.reduce((n, x) => n + x.byteLength, frame.byteLength) > 1024) {
        return ws.close(1009, 'too much data before pairing')
      }
      half.pending.push(frame)
      ws.serializeAttachment(half)
      return
    }
    if (frame.byteLength > 8192) return ws.close(1009, 'invalid relay request')
    let msg: RendezvousMessage
    try {
      msg = RendezvousMessage.fromBinary(new Uint8Array(frame))
    } catch {
      return ws.close(1002, 'invalid relay request')
    }
    if (msg.union.oneofKind !== 'requestRelay') return ws.close(1002, 'expected RequestRelay')
    const { uuid, id } = msg.union.requestRelay
    const [ticket] = this.sql.exec('SELECT target, expires FROM tickets WHERE uuid = ? AND expires > ?', uuid, Date.now()).toArray()
    if (!ticket || (id && id !== ticket.target)) return ws.close(1008, 'unknown relay ticket')
    const role: Role = id ? 'controller' : 'controlled'
    const first = this.waiting.get(uuid)
    if (!first) {
      this.waiting.set(uuid, ws)
      ws.serializeAttachment({ uuid, role, paired: false, pending: [], expires: ticket.expires })
      console.log(`relay ${uuid.slice(0, 8)} waiting: ${role}`)
      return
    }
    const half: Half = first.deserializeAttachment()
    if (first.readyState !== 1 || half.role === role) return ws.close(1008, 'invalid relay peer')
    this.sql.exec('DELETE FROM tickets WHERE uuid = ?', uuid)
    this.waiting.delete(uuid)
    first.serializeAttachment({ uuid, role: half.role, paired: true, pending: [] })
    ws.serializeAttachment({ uuid, role, paired: true, pending: [] })
    this.link(first, ws)
    for (const data of half.pending) ws.send(data)
    console.log(`relay ${uuid.slice(0, 8)} paired; buffered=${half.pending.length}`)
  }

  webSocketClose(ws: WebSocket) {
    const peer = this.peers.get(ws)
    if (peer) {
      this.peers.delete(ws)
      this.peers.delete(peer)
      if (peer.readyState === 1) peer.close(1000, 'peer disconnected')
    } else {
      const uuid = ws.deserializeAttachment()?.uuid
      if (uuid && this.waiting.get(uuid) === ws) {
        this.waiting.delete(uuid)
        this.sql.exec('DELETE FROM tickets WHERE uuid = ?', uuid)
      }
    }
    if (ws.readyState < 3) ws.close(1000, 'closed')
  }

  webSocketError(ws: WebSocket) {
    this.webSocketClose(ws)
  }
}
