// hbb_common::AddrMangle. Empty addresses decode to 0.0.0.0:0, the
// lazily initialized LAST_RELAY_MSG sentinel in RustDesk 1.5.5.
// Use Cloudflare's connecting IP (never a user-supplied protobuf address).
// The source port is not exposed by Workers; use a per-request logical port.
export function peerAddress(ip: string): Uint8Array {
  const [random] = crypto.getRandomValues(new Uint16Array(1))
  const port = random || 1
  if (ip.includes(':')) {
    const host = new URL(`http://[${ip}]/`).hostname.slice(1, -1)
    const [left, right] = host.split('::')
    const head = left ? left.split(':') : []
    const tail = right ? right.split(':') : []
    const words = [...head, ...Array(8 - head.length - tail.length).fill('0'), ...tail]
    const addr = new DataView(new ArrayBuffer(18))
    words.forEach((word, i) => addr.setUint16(i * 2, parseInt(word, 16)))
    addr.setUint16(16, port, true)
    return new Uint8Array(addr.buffer)
  }
  const octets = ip.split('.').map(Number)
  if (octets.length !== 4 || octets.some(n => !Number.isInteger(n) || n < 0 || n > 255)) throw new Error('Invalid peer IP')
  const addr = BigInt(new DataView(Uint8Array.from(octets).buffer).getUint32(0, true))
  const tm = BigInt(Date.now() * 1000) & 0xffffffffn
  let value = ((addr + tm) << 49n) | (tm << 17n) | (BigInt(port) + (tm & 65535n))
  const bytes = []
  while (value) {
    bytes.push(Number(value & 255n))
    value >>= 8n
  }
  return Uint8Array.from(bytes)
}
