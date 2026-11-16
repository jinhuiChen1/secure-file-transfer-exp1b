<script setup lang="ts">
import { onMounted, onUnmounted, ref } from 'vue'
import { CHUNK, MAX_FILE, pack, unpack } from '../../backend/src/protocol'

interface FileInfo { id: string; name: string; size: number; sha256: string }
type Reply = ReturnType<typeof unpack>
const user = ref('')
const username = ref('alice')
const password = ref('')
const files = ref<FileInfo[]>([])
const status = ref('')
const busy = ref(false)
const connected = ref(false)
const progress = ref(0)
const keyFile = ref<File>()
let partialDownload: { fileId: string; bytes: Uint8Array<ArrayBuffer>; offset: number } | undefined
let socket: WebSocket | undefined
let requestId = 0
const pending = new Map<number, { resolve: (reply: Reply) => void; reject: (error: Error) => void }>()

function connect() {
  socket?.close()
  return new Promise<void>((resolve, reject) => {
    const connection = new WebSocket(`wss://${location.host}/transfer`)
    socket = connection
    connection.binaryType = 'arraybuffer'
    connection.onopen = () => { connected.value = true; resolve() }
    connection.onerror = () => reject(new Error('无法建立 WSS 连接'))
    connection.onclose = () => {
      if (socket !== connection) return
      connected.value = false
      for (const request of pending.values()) request.reject(new Error('连接已关闭'))
      pending.clear()
      reject(new Error('连接已关闭'))
    }
    connection.onmessage = event => {
      try {
        const reply = unpack(new Uint8Array(event.data))
        const request = pending.get(reply.header.requestId)
        pending.delete(reply.header.requestId)
        if (reply.header.type === 'OK' || reply.header.code === 'THROTTLED') request?.resolve(reply)
        else request?.reject(new Error(String(reply.header.code)))
      } catch {
        connection.close(1002)
      }
    }
  })
}

async function sendRequest(type: string, fields: Record<string, unknown> = {}, data?: Uint8Array) {
  const connection = socket
  if (connection?.readyState !== WebSocket.OPEN) throw new Error('请先连接服务器')
  // Pace chunks below the server's per-connection message limit.
  if (type.endsWith('_CHUNK')) await new Promise(resolve => setTimeout(resolve, 5))
  const id = ++requestId
  const frame = pack({ type, requestId: id, ...fields }, data)
  let timeout: ReturnType<typeof setTimeout> | undefined
  try {
    return await new Promise<Reply>((resolve, reject) => {
      pending.set(id, { resolve, reject })
      timeout = setTimeout(() => {
        reject(new Error('服务器响应超时'))
        connection.close()
      }, 15_000)
      connection.send(frame)
    })
  } finally {
    clearTimeout(timeout)
    pending.delete(id)
  }
}

async function request(type: string, fields: Record<string, unknown> = {}, data?: Uint8Array) {
  while (true) {
    const reply = await sendRequest(type, fields, data)
    if (reply.header.code !== 'THROTTLED') return reply
    await new Promise(resolve => setTimeout(resolve, Number(reply.header.retryAfterMs)))
  }
}

async function refresh() {
  const result: FileInfo[] = []
  let offset: number | null = 0
  while (offset !== null) {
    const { header } = await request('LIST', { offset })
    result.push(...header.files as FileInfo[])
    offset = header.next as number | null
  }
  files.value = result
}

async function run(operation: () => Promise<void>) {
  if (busy.value) return
  busy.value = true
  status.value = ''
  progress.value = 0
  try { await operation() }
  catch (error) { status.value = error instanceof Error ? error.message : String(error) }
  finally { busy.value = false }
}

async function post(path: string, body: Record<string, unknown>) {
  const response = await fetch(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
  if (!response.ok) throw new Error(response.status === 429 ? '请求过于频繁，请稍后再试' : '认证失败，请检查账号和凭据')
  return response.json()
}

async function finishLogin(name: string) {
  password.value = ''
  keyFile.value = undefined
  user.value = name
  await connect()
  await refresh()
}

function login() {
  return run(async () => {
    const result = await post('/api/login', { user: username.value, password: password.value })
    await finishLogin(result.user)
  })
}

function selectKey(event: Event) {
  keyFile.value = (event.target as HTMLInputElement).files?.[0]
}

function loginWithKey() {
  return run(async () => {
    const file = keyFile.value
    if (!file || file.size > 4096) throw new Error('请选择 P-256 PKCS#8 PEM 私钥')
    const pem = await file.text()
    const match = /^-----BEGIN PRIVATE KEY-----\s+([\s\S]+?)\s+-----END PRIVATE KEY-----$/.exec(pem.trim())
    if (!match?.[1]) throw new Error('私钥格式应为未加密的 PKCS#8 PEM')
    const der = Uint8Array.from(atob(match[1].replace(/\s/g, '')), char => char.charCodeAt(0))
    const key = await crypto.subtle.importKey('pkcs8', der, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign'])
    const { challenge } = await post('/api/key-challenge', { user: username.value })
    const signature = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, new TextEncoder().encode(challenge))
    const hex = [...new Uint8Array(signature)].map(value => value.toString(16).padStart(2, '0')).join('')
    const result = await post('/api/key-login', { challenge, signature: hex })
    await finishLogin(result.user)
  })
}

function logout() {
  return run(async () => {
    const response = await fetch('/api/logout', { method: 'POST' })
    if (!response.ok) throw new Error('退出失败')
    socket?.close()
    connected.value = false
    partialDownload = undefined
    files.value = []
    user.value = ''
  })
}

async function digest(bytes: ArrayBuffer) {
  return [...new Uint8Array(await crypto.subtle.digest('SHA-256', bytes))]
    .map(value => value.toString(16).padStart(2, '0')).join('')
}

function upload(event: Event) {
  const input = event.target as HTMLInputElement
  const file = input.files?.[0]
  input.value = ''
  if (!file) return
  return run(async () => {
    if (file.size > MAX_FILE) throw new Error('单个文件最多 32 MiB')
    const bytes = new Uint8Array(await file.arrayBuffer())
    const sha256 = await digest(bytes.buffer)
    const { header } = await request('UPLOAD_INIT', { name: file.name, size: file.size, sha256 })
    const transferId = header.transferId
    const start = Number(header.offset)
    if (!Number.isSafeInteger(start) || start < 0 || start > bytes.length) throw new Error('服务端续传偏移无效')
    if (start > 0) status.value = `从 ${start.toLocaleString()} 字节继续上传`
    for (let offset = start; offset < bytes.length; offset += CHUNK) {
      const chunk = bytes.subarray(offset, offset + CHUNK)
      const reply = await request('UPLOAD_CHUNK', { transferId, offset }, chunk)
      if (reply.header.offset !== offset + chunk.length) throw new Error('接收偏移量不一致')
      progress.value = Math.floor((offset + chunk.length) * 100 / bytes.length)
    }
    await request('UPLOAD_FINISH', { transferId })
    progress.value = 100
    await refresh()
    status.value = '上传成功，服务端已校验 SHA-256'
  })
}

function download(item: FileInfo) {
  return run(async () => {
    const { header } = await request('DOWNLOAD_INIT', { fileId: item.id })
    const file = header.file as FileInfo
    if (partialDownload?.fileId !== file.id) {
      partialDownload = { fileId: file.id, bytes: new Uint8Array(file.size), offset: 0 }
    }
    const state = partialDownload
    const bytes = state.bytes
    if (state.offset > 0) status.value = `从 ${state.offset.toLocaleString()} 字节继续下载`
    for (let offset = state.offset; offset < file.size; offset += CHUNK) {
      const reply = await request('DOWNLOAD_CHUNK', { fileId: file.id, offset })
      if (reply.header.offset !== offset || reply.data.length !== Math.min(CHUNK, file.size - offset)) {
        throw new Error('下载分块长度或偏移错误')
      }
      bytes.set(reply.data, offset)
      state.offset = offset + reply.data.length
      progress.value = Math.floor((offset + reply.data.length) * 100 / file.size)
    }
    partialDownload = undefined
    if (await digest(bytes.buffer) !== file.sha256) throw new Error('下载 SHA-256 校验失败')
    const url = URL.createObjectURL(new Blob([bytes]))
    const link = document.createElement('a')
    link.href = url
    link.download = file.name
    link.click()
    setTimeout(() => URL.revokeObjectURL(url), 30_000)
    progress.value = 100
    status.value = '下载完成，SHA-256 一致'
  })
}

onMounted(() => run(async () => {
  const response = await fetch('/api/session')
  user.value = (await response.json()).user ?? ''
  if (user.value) {
    await connect()
    await refresh()
  }
}))
onUnmounted(() => socket?.close())
</script>

<template>
  <main>
    <header>
      <div class="eyebrow">软件与系统安全 · 实验 1B</div>
      <h1>安全文件传输</h1>
    </header>
    <form v-if="!user" @submit.prevent="login">
      <label>账号 <input v-model="username" autocomplete="username" required /></label>
      <label>密码 <input v-model="password" type="password" autocomplete="current-password" required /></label>
      <button :disabled="busy">密码登录</button>
      <label>P-256 私钥 <input type="file" accept=".pem" @change="selectKey" /></label>
      <button type="button" :disabled="busy || !keyFile || !username" @click="loginWithKey">公钥登录</button>
    </form>
    <section v-else>
      <div class="toolbar">
        <strong>{{ user }} · {{ connected ? 'WSS 已连接' : '连接已断开' }}</strong>
        <button v-if="connected" @click="socket?.close()">断开连接</button>
        <button v-if="!connected" :disabled="busy" @click="run(async () => { await connect(); await refresh() })">重新连接</button>
        <button :disabled="busy || !connected" @click="run(refresh)">刷新列表</button>
        <button :disabled="busy" @click="logout">退出</button>
      </div>
      <label>上传文件（最多 32 MiB） <input type="file" :disabled="busy || !connected" @change="upload" /></label>
      <progress :value="progress" max="100">{{ progress }}%</progress>
      <p v-if="!files.length">暂无文件</p>
      <ul v-else>
        <li v-for="file in files" :key="file.id">
          <div><strong>{{ file.name }}</strong> · {{ file.size.toLocaleString() }} 字节
            <code>{{ file.sha256 }}</code>
          </div>
          <button :disabled="busy || !connected" @click="download(file)">下载</button>
        </li>
      </ul>
    </section>
    <p v-if="status" role="status">{{ status }}</p>
  </main>
</template>

<style>
* { box-sizing: border-box; }
body { margin: 0; background: #eef2f6; color: #162635; font: 16px/1.6 system-ui, sans-serif; }
main { max-width: 840px; margin: 48px auto; padding: 32px; background: white; border-radius: 12px; }
.eyebrow, code { color: #4c6576; }
h1 { margin: 0 0 24px; }
label { display: grid; gap: 6px; margin: 12px 0; }
input, button { font: inherit; }
input:not([type=file]), button { border: 1px solid #7891a3; border-radius: 6px; padding: 6px 10px; }
input:not([type=file]) { width: min(100%, 320px); }
button { background: #184d70; color: white; cursor: pointer; }
button:disabled { opacity: .5; cursor: default; }
.toolbar { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
.toolbar strong { margin-right: auto; }
progress { width: 100%; }
ul { padding: 0; list-style: none; }
li { display: flex; gap: 12px; align-items: center; justify-content: space-between; padding: 12px 0; border-bottom: 1px solid #dce5ea; }
code { display: block; overflow-wrap: anywhere; font-size: .78rem; }
li div { min-width: 0; overflow-wrap: anywhere; }
li button { flex-shrink: 0; }
</style>

