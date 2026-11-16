export const CHUNK = 64 * 1024
export const MAX_FILE = 32 * 1024 * 1024
export const MAX_HEADER = 4096

export interface Frame {
  version: 1
  type: string
  requestId: number
  payloadLength: number
  [field: string]: unknown
}

export function pack(header: Omit<Frame, 'version' | 'payloadLength'>, data: Uint8Array = new Uint8Array()) {
  const json = new TextEncoder().encode(JSON.stringify({ ...header, version: 1, payloadLength: data.length }))
  if (json.length > MAX_HEADER || data.length > CHUNK) throw new Error('消息超限')
  const result = new Uint8Array(4 + json.length + data.length)
  new DataView(result.buffer).setUint32(0, json.length)
  result.set(json, 4)
  result.set(data, 4 + json.length)
  return result
}

export function unpack(bytes: Uint8Array) {
  if (bytes.length < 4) throw new Error('报头缺失')
  const length = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(0)
  if (length < 2 || length > MAX_HEADER || length + 4 > bytes.length) throw new Error('报头长度错误')
  const header = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes.subarray(4, length + 4))) as Frame
  const data = bytes.subarray(length + 4)
  if (!header || header.version !== 1 || typeof header.type !== 'string' ||
      !Number.isSafeInteger(header.requestId) || header.requestId < 1 ||
      header.payloadLength !== data.length || data.length > CHUNK) throw new Error('无效消息')
  return { header, data }
}

