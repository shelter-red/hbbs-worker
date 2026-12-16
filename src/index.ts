import { Hono } from 'hono'
import { Hbbs, signingKey } from './hbbs'
import { Hbbr, relay } from './relay'

export { Hbbs, Hbbr }

const app = new Hono<{ Bindings: Env }>()

app.get('/ws/id', c => {
  const id = c.env.HBBS.idFromName('hbbs')
  return c.env.HBBS.get(id).fetch(c.req.raw)
})

app.get('/ws/relay', c => relay(c.env).fetch(c.req.raw))

// Only expose the derived Ed25519 public key, never the input secret.
app.get('/server-key.pub', c => {
  const publicKey = signingKey(c.env)?.publicKey
  if (!publicKey) return c.notFound()
  c.header('Cache-Control', 'no-store')
  return c.text(btoa(String.fromCharCode(...publicKey)))
})

app.all('/api/*', c => c.json({}, 404))

export default app
