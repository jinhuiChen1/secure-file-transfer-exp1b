import { createHash, createPublicKey, verify, randomBytes, randomUUID, scrypt, timingSafeEqual } from 'node:crypto'
import { createServer } from 'node:https'
import { Socket } from 'node:net'
import { closeSync, fstatSync, ftruncateSync, mkdirSync, openSync, readFileSync, readdirSync, readSync, renameSync, unlinkSync, writeSync } from 'node:fs'
import { resolve, join } from 'node:path'
import { promisify } from 'node:util'
import { DatabaseSync } from 'node:sqlite'
import express from 'express'
import { WebSocketServer } from 'ws'
import { CHUNK, MAX_FILE, MAX_HEADER, pack, unpack } from './protocol'

const port = Number(process.env.PORT ?? 8443)
const origin = process.env.APP_ORIGIN ?? `https://localhost:${port}`
const dataDir = resolve(process.env.DATA_DIR ?? 'data')
const fileDir = join(dataDir, 'files')
const quota = 128 * 1024 * 1024
const sessionMs = 60 * 60 * 1000
const hashPassword = promisify(scrypt)
const app = express()
const server = createServer({
  key: readFileSync(resolve(process.env.TLS_KEY ?? 'certs/server.key')),
  cert: readFileSync(resolve(process.env.TLS_CERT ?? 'certs/server.pem')),
  minVersion: 'TLSv1.2',
}, app)
server.maxConnections = 128
server.headersTimeout = 10_000
server.requestTimeout = 15_000

mkdirSync(fileDir, { recursive: true })
const db = new DatabaseSync(join(dataDir, 'app.sqlite'))
db.exec(`
  CREATE TABLE IF NOT EXISTS users (name TEXT PRIMARY KEY, salt TEXT NOT NULL, hash TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS files (
    id TEXT PRIMARY KEY, owner TEXT NOT NULL, name TEXT NOT NULL,
    size INTEGER NOT NULL, sha256 TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS partials (
    id TEXT PRIMARY KEY, owner TEXT NOT NULL, name TEXT NOT NULL,
    size INTEGER NOT NULL, sha256 TEXT NOT NULL, UNIQUE(owner, name, size, sha256)
  );
  CREATE INDEX IF NOT EXISTS files_owner ON files(owner);
`)
const findUser = db.prepare('SELECT salt, hash FROM users WHERE name = ?')
const addUser = db.prepare('INSERT OR IGNORE INTO users VALUES (?, ?, ?)')
const listFiles = db.prepare('SELECT id, name, size, sha256 FROM files WHERE owner = ? ORDER BY rowid DESC')
const findFile = db.prepare('SELECT id, name, size, sha256 FROM files WHERE owner = ? AND id = ?')
const usage = db.prepare('SELECT COUNT(*) AS count, COALESCE(SUM(size), 0) AS bytes FROM files WHERE owner = ?')
const addFile = db.prepare('INSERT INTO files VALUES (?, ?, ?, ?, ?)')
const fileExists = db.prepare('SELECT 1 FROM files WHERE id = ?')
const partialExists = db.prepare('SELECT 1 FROM partials WHERE id = ?')
const findPartial = db.prepare('SELECT id FROM partials WHERE owner = ? AND name = ? AND size = ? AND sha256 = ?')
const addPartial = db.prepare('INSERT INTO partials VALUES (?, ?, ?, ?, ?)')
const removePartial = db.prepare('DELETE FROM partials WHERE id = ?')
const reservedUsage = db.prepare('SELECT COUNT(*) AS count, COALESCE(SUM(size), 0) AS bytes FROM partials WHERE owner = ?')
for (const entry of readdirSync(fileDir)) {
  if ((/^[0-9a-f-]{36}\.part$/.test(entry) && !partialExists.get(entry.slice(0, -5))) ||
      (/^[0-9a-f-]{36}\.bin$/.test(entry) && !fileExists.get(entry.slice(0, -4)))) {
    const id = entry.slice(0, -4)
    if (entry.endsWith('.bin') && partialExists.get(id)) {
      renameSync(join(fileDir, entry), join(fileDir, id + '.part'))
    } else {
      unlinkSync(join(fileDir, entry))
    }
  }
}

for (const row of db.prepare('SELECT id FROM partials').all()) {
  if (!readdirSync(fileDir).includes(String(row.id) + '.part')) removePartial.run(row.id!)
}

interface Session { user: string; expires: number }
interface Upload {
  id: string; owner: string; name: string; size: number; sha256: string
  fd: number; offset: number
}
const sessions = new Map<string, Session>()
const uploads = new Map<string, Upload>()
const cookie = { secure: true, httpOnly: true, sameSite: 'strict', path: '/' } as const
const tokenFrom = (header?: string) => /(?:^|;\s*)session=([0-9a-f]{64})(?:;|$)/.exec(header ?? '')?.[1] ?? ''
function getSession(token: string) {
  const session = sessions.get(token)
  return session && session.expires > Date.now() ? session : undefined
}

const sockets = new WebSocketServer({ noServer: true, maxPayload: 4 + MAX_HEADER + CHUNK })
const connections = new Map<import('ws').WebSocket, string>()
const loginAttempts = new Map<string, number>()
let activeLogins = 0
setInterval(() => loginAttempts.clear(), 60_000).unref()

app.disable('x-powered-by')
app.use('/api', (_request, response, next) => {
  response.set('Cache-Control', 'no-store')
  next()
})
app.get('/api/health', (_request, response) => response.json({ status: 'ok' }))
app.get('/api/session', (request, response) => {
  response.json({ user: getSession(tokenFrom(request.headers.cookie))?.user ?? null })
})
const publicKeys = new Map<string, ReturnType<typeof createPublicKey>>()
for (const user of ['alice', 'bob']) {
  const encoded = process.env[user.toUpperCase() + '_PUBLIC_KEY']
  if (!encoded) continue
  const key = createPublicKey({ key: Buffer.from(encoded, 'base64'), type: 'spki', format: 'der' })
  if (key.asymmetricKeyType !== 'ec' || key.asymmetricKeyDetails?.namedCurve !== 'prime256v1') {
    throw new Error('Login public keys must use P-256')
  }
  publicKeys.set(user, key)
}

const challenges = new Map<string, { user: string; expires: number }>()
function permitLogin(request: express.Request, response: express.Response) {
  if (request.get('origin') !== origin) { response.sendStatus(403); return false }
  const ip = request.ip ?? 'unknown'
  const attempts = loginAttempts.get(ip) ?? 0
  if (attempts >= 30 || (!loginAttempts.has(ip) && loginAttempts.size >= 1024)) {
    response.sendStatus(429)
    return false
  }
  loginAttempts.set(ip, attempts + 1)
  return true
}

function signIn(request: express.Request, response: express.Response, user: string) {
  const oldToken = tokenFrom(request.headers.cookie)
  sessions.delete(oldToken)
  for (const [socket, sessionToken] of connections) {
    if (sessionToken === oldToken) socket.close(1008, 'Session replaced')
  }
  if (sessions.size >= 128) { response.sendStatus(429); return }
  const token = randomBytes(32).toString('hex')
  sessions.set(token, { user, expires: Date.now() + sessionMs })
  response.cookie('session', token, { ...cookie, maxAge: sessionMs }).json({ user })
}

app.post('/api/key-challenge', express.json({ limit: '2kb' }), (request, response) => {
  if (!permitLogin(request, response)) return
  const user = request.body?.user
  if (typeof user !== 'string' || !publicKeys.has(user)) { response.sendStatus(401); return }
  if (challenges.size >= 128) { response.sendStatus(429); return }
  const nonce = randomBytes(32).toString('hex')
  const challenge = `exp1b-key-login:${origin}:${user}:${nonce}`
  challenges.set(challenge, { user, expires: Date.now() + 60_000 })
  response.json({ challenge })
})

app.post('/api/key-login', express.json({ limit: '2kb' }), (request, response) => {
  if (!permitLogin(request, response)) return
  const { challenge, signature } = request.body ?? {}
  if (typeof challenge !== 'string' || typeof signature !== 'string' || !/^[a-f0-9]{128}$/.test(signature)) {
    response.sendStatus(400)
    return
  }
  const pending = challenges.get(challenge)
  challenges.delete(challenge)
  const key = pending && publicKeys.get(pending.user)
  if (!pending || pending.expires <= Date.now() || !key ||
      !verify('sha256', Buffer.from(challenge), { key, dsaEncoding: 'ieee-p1363' }, Buffer.from(signature, 'hex'))) {
    response.sendStatus(401)
    return
  }
  signIn(request, response, pending.user)
})

app.post('/api/login', express.json({ limit: '2kb' }), async (request, response) => {
  if (!permitLogin(request, response)) return
  if (activeLogins >= 4) { response.sendStatus(429); return }
  const { user, password } = request.body ?? {}
  if (typeof user !== 'string' || user.length > 64 || typeof password !== 'string' || password.length > 128) {
    response.sendStatus(400)
    return
  }
  const record = findUser.get(user)
  activeLogins++
  try {
    const hash = await hashPassword(password, String(record?.salt ?? 'unknown-user-salt'), 64) as Buffer
    if (!record || !timingSafeEqual(hash, Buffer.from(String(record.hash), 'hex'))) {
      response.sendStatus(401)
      return
    }
    signIn(request, response, user)
  } finally {
    activeLogins--
  }
})
app.post('/api/logout', (request, response) => {
  if (request.get('origin') !== origin) { response.sendStatus(403); return }
  const token = tokenFrom(request.headers.cookie)
  sessions.delete(token)
  for (const [socket, sessionToken] of connections) {
    if (sessionToken === token) socket.close(1008, 'Signed out')
  }
  response.clearCookie('session', cookie).sendStatus(204)
})
app.use(express.static(resolve(process.env.FRONTEND_DIR ?? '../frontend/dist')))

const rates = new Map([['alice', 1024 * 1024], ['bob', 256 * 1024]])
const bandwidth = new Map<string, { tokens: number; time: number }>()
function retryAfter(user: string, bytes: number) {
  const now = performance.now()
  const rate = rates.get(user) ?? 256 * 1024
  const previous = bandwidth.get(user) ?? { tokens: CHUNK, time: now }
  const tokens = Math.min(CHUNK, previous.tokens + (now - previous.time) * rate / 1000)
  if (tokens < bytes) return Math.ceil((bytes - tokens) * 1000 / rate)
  bandwidth.set(user, { tokens: tokens - bytes, time: now })
  return 0
}

server.on('upgrade', (request, socket, head) => {
  const token = tokenFrom(request.headers.cookie)
  const session = getSession(token)
  if (request.url !== '/transfer' || request.headers.origin !== origin || !session) {
    socket.end('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n')
    return
  }
  if (connections.size >= 32 || [...connections.values()].filter(value => value === token).length >= 4) {
    socket.end('HTTP/1.1 429 Too Many Requests\r\nConnection: close\r\n\r\n')
    return
  }
  sockets.handleUpgrade(request, socket, head, ws => {
    connections.set(ws, token)
    const connectionId = randomUUID()
    let upload: Upload | undefined
    let alive = true
    let messages = 0
    let rateStart = Date.now()
    if (socket instanceof Socket) socket.setKeepAlive(true, 30_000)
    console.log(`Connected ${connectionId} (${session.user})`)
    ws.on('pong', () => { alive = true })
    ws.on('error', error => console.warn(connectionId, error.message))
    const keepAlive = setInterval(() => {
      if (!alive || !getSession(token)) { ws.terminate(); return }
      alive = false
      ws.ping()
    }, 20_000)

    function releaseUpload(discard = false) {
      if (!upload) return
      const current = upload
      upload = undefined
      uploads.delete(current.id)
      closeSync(current.fd)
      if (discard) {
        unlinkSync(join(fileDir, current.id + '.part'))
        removePartial.run(current.id)
      }
    }

    ws.on('close', () => {
      clearInterval(keepAlive)
      connections.delete(ws)
      try { releaseUpload() } catch (error) { console.error(error) }
      console.log(`Disconnected ${connectionId}`)
    })

    ws.on('message', (raw, binary) => {
      if (!getSession(token)) { ws.close(1008, 'Session expired'); return }
      if (Date.now() - rateStart >= 1000) { messages = 0; rateStart = Date.now() }
      if (++messages > 400 || ws.bufferedAmount > 4 * CHUNK) { ws.terminate(); return }
      let frame
      try {
        if (!binary || !Buffer.isBuffer(raw)) throw new Error()
        frame = unpack(raw)
      } catch {
        ws.close(1007, 'Invalid frame')
        return
      }
      const { header: h, data } = frame
      const reply = (fields: Record<string, unknown> = {}, body?: Uint8Array) =>
        ws.send(pack({ type: 'OK', requestId: h.requestId, ...fields }, body))
      const fail = (code: string, retryAfterMs?: number) =>
        ws.send(pack({ type: 'ERROR', requestId: h.requestId, code, retryAfterMs }))
      const limited = (bytes: number) => {
        const wait = retryAfter(session.user, bytes)
        if (wait) fail('THROTTLED', wait)
        return wait > 0
      }
      if (h.type !== 'UPLOAD_CHUNK') console.log(connectionId, h.type)
      try {
        if (data.length && h.type !== 'UPLOAD_CHUNK') { fail('BAD_PAYLOAD'); return }
        switch (h.type) {
          case 'LIST': {
            const offset = Number(h.offset ?? 0)
            if (!Number.isSafeInteger(offset) || offset < 0 || offset > 100) { fail('BAD_OFFSET'); return }
            const files = listFiles.all(session.user)
            reply({ files: files.slice(offset, offset + 4), next: offset + 4 < files.length ? offset + 4 : null })
            return
          }
          case 'UPLOAD_INIT': {
            const { name, size, sha256 } = h
            if (upload) { fail('BUSY'); return }
            if (typeof name !== 'string' || !name.trim() || name.length > 128 ||
                /[\x00-\x1f\\/]/.test(name) || typeof size !== 'number' || !Number.isSafeInteger(size) ||
                size < 0 || size > MAX_FILE || typeof sha256 !== 'string' || !/^[a-f0-9]{64}$/.test(sha256)) {
              fail('BAD_FILE')
              return
            }
            const existing = findPartial.get(session.user, name, size, sha256)
            const id = existing ? String(existing.id) : randomUUID()
            if (uploads.has(id)) { fail('BUSY'); return }
            if (!existing) {
              const used = usage.get(session.user)!
              const reserved = reservedUsage.get(session.user)!
              if (Number(used.count) + Number(reserved.count) >= 100 ||
                  Number(used.bytes) + Number(reserved.bytes) + size > quota) {
                fail('QUOTA')
                return
              }
            }
            const path = join(fileDir, id + '.part')
            const fd = openSync(path, existing ? 'r+' : 'wx', 0o600)
            try {
              const offset = fstatSync(fd).size
              if (!existing) addPartial.run(id, session.user, name, size, sha256)
              upload = { id, owner: session.user, name, size, sha256, offset, fd }
            } catch (error) {
              closeSync(fd)
              if (!existing) unlinkSync(path)
              throw error
            }
            uploads.set(id, upload)
            reply({ transferId: id, offset: upload.offset })
            return
          }
          case 'UPLOAD_CHUNK': {
            if (!upload || h.transferId !== upload.id || h.offset !== upload.offset ||
                !data.length || upload.offset + data.length > upload.size) { fail('BAD_CHUNK'); return }
            if (limited(data.length)) return
            try {
              if (writeSync(upload.fd, data, 0, data.length, upload.offset) !== data.length) throw new Error('Short write')
            } catch (error) {
              ftruncateSync(upload.fd, upload.offset)
              throw error
            }
            upload.offset += data.length
            reply({ offset: upload.offset })
            return
          }
          case 'UPLOAD_ABORT':
            if (!upload || h.transferId !== upload.id) { fail('UNKNOWN_UPLOAD'); return }
            releaseUpload(true)
            reply()
            return
          case 'UPLOAD_FINISH': {
            if (!upload || h.transferId !== upload.id) { fail('UNKNOWN_UPLOAD'); return }
            const current = upload
            const temp = join(fileDir, current.id + '.part')
            const target = join(fileDir, current.id + '.bin')
            if (current.offset !== current.size) { fail('INCOMPLETE'); return }
            if (createHash('sha256').update(readFileSync(temp)).digest('hex') !== current.sha256) {
              releaseUpload(true)
              fail('INTEGRITY')
              return
            }
            releaseUpload()
            renameSync(temp, target)
            db.exec('BEGIN')
            try {
              addFile.run(current.id, session.user, current.name, current.size, current.sha256)
              removePartial.run(current.id)
              db.exec('COMMIT')
            } catch (error) {
              db.exec('ROLLBACK')
              renameSync(target, temp)
              throw error
            }
            reply({ fileId: current.id })
            return
          }
          case 'DOWNLOAD_INIT':
          case 'DOWNLOAD_CHUNK': {
            const file = typeof h.fileId === 'string' ? findFile.get(session.user, h.fileId) : undefined
            if (!file) { fail('FILE_NOT_FOUND'); return }
            if (h.type === 'DOWNLOAD_INIT') { reply({ file }); return }
            const size = Number(file.size)
            const offset = h.offset
            if (typeof offset !== 'number' || !Number.isSafeInteger(offset) || offset < 0 || offset >= size) {
              fail('BAD_OFFSET')
              return
            }
            const length = Math.min(CHUNK, size - offset)
            if (limited(length)) return
            const body = Buffer.alloc(length)
            const fd = openSync(join(fileDir, String(file.id) + '.bin'), 'r')
            try {
              if (readSync(fd, body, 0, body.length, offset) !== body.length) throw new Error('Short read')
            } finally { closeSync(fd) }
            reply({ offset }, body)
            return
          }
          default: fail('UNKNOWN_TYPE')
        }
      } catch (error) {
        console.error(connectionId, error)
        try { releaseUpload() } catch (cleanupError) { console.error(cleanupError) }
        fail('IO_ERROR')
      }
    })
  })
})

setInterval(() => {
  for (const [id, challenge] of challenges) if (challenge.expires <= Date.now()) challenges.delete(id)
  for (const [token, session] of sessions) if (session.expires <= Date.now()) sessions.delete(token)
}, 30_000).unref()

async function start() {
  for (const [name, env] of [['alice', 'ALICE_PASSWORD'], ['bob', 'BOB_PASSWORD']] as const) {
    const password = process.env[env]
    if (findUser.get(name)) continue
    if (!password || password.length < 12 || password.length > 128) {
      throw new Error(`Set ${env} (12–128 characters) before first launch.`)
    }
    const salt = randomBytes(16).toString('hex')
    const hash = await hashPassword(password, salt, 64) as Buffer
    addUser.run(name, salt, hash.toString('hex'))
  }
  server.listen(port, process.env.BIND_HOST ?? 'localhost', () => console.log(origin))
}
void start().catch(error => { console.error(error.message); process.exitCode = 1 })

