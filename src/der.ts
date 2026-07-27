// just enough DER to build a pkcs#10 request. every value is length prefixed,
// and lengths over 127 are written as a count byte then big endian bytes

export const enum Tag {
  BOOLEAN = 0x01,
  INTEGER = 0x02,
  BIT_STRING = 0x03,
  OCTET_STRING = 0x04,
  NULL = 0x05,
  OID = 0x06,
  UTF8_STRING = 0x0c,
  PRINTABLE_STRING = 0x13,
  IA5_STRING = 0x16,
  SEQUENCE = 0x30,
  SET = 0x31
}

export function len (n: number): Uint8Array {
  if (n < 0x80) return new Uint8Array([n])
  const bytes: number[] = []
  let v = n
  while (v > 0) {
    bytes.unshift(v & 0xff)
    v >>>= 8
  }
  return new Uint8Array([0x80 | bytes.length, ...bytes])
}

export function tlv (tag: number, body: Uint8Array): Uint8Array {
  const l = len(body.length)
  const out = new Uint8Array(1 + l.length + body.length)
  out[0] = tag
  out.set(l, 1)
  out.set(body, 1 + l.length)
  return out
}

export function concat (parts: Uint8Array[]): Uint8Array {
  let n = 0
  for (const p of parts) n += p.length
  const out = new Uint8Array(n)
  let at = 0
  for (const p of parts) {
    out.set(p, at)
    at += p.length
  }
  return out
}

export function seq (...parts: Uint8Array[]): Uint8Array {
  return tlv(Tag.SEQUENCE, concat(parts))
}

export function set (...parts: Uint8Array[]): Uint8Array {
  return tlv(Tag.SET, concat(parts))
}

export function integer (n: number): Uint8Array {
  if (n === 0) return tlv(Tag.INTEGER, new Uint8Array([0]))
  const bytes: number[] = []
  let v = n
  while (v > 0) {
    bytes.unshift(v & 0xff)
    v = Math.floor(v / 256)
  }
  // a leading bit of 1 would read as negative, so pad it
  if (bytes[0] & 0x80) bytes.unshift(0)
  return tlv(Tag.INTEGER, new Uint8Array(bytes))
}

export function nullValue (): Uint8Array {
  return new Uint8Array([Tag.NULL, 0])
}

/** a bit string with no unused trailing bits */
export function bitString (body: Uint8Array): Uint8Array {
  return tlv(Tag.BIT_STRING, concat([new Uint8Array([0]), body]))
}

export function utf8 (s: string): Uint8Array {
  return tlv(Tag.UTF8_STRING, new TextEncoder().encode(s))
}

export function ia5 (s: string): Uint8Array {
  for (let i = 0; i < s.length; i++) {
    if (s.charCodeAt(i) > 127) throw new RangeError(`${JSON.stringify(s)} is not ascii`)
  }
  return tlv(Tag.IA5_STRING, new TextEncoder().encode(s))
}

/** context specific tag, e.g. [0] for the attributes of a request */
export function context (n: number, body: Uint8Array, constructed = true): Uint8Array {
  return tlv(0x80 | (constructed ? 0x20 : 0) | n, body)
}

/**
 * dotted oid to der. the first two arcs share a byte, the rest are base 128
 * with a continuation bit
 */
export function oid (dotted: string): Uint8Array {
  const parts = dotted.split('.').map((p) => {
    const n = Number(p)
    if (!Number.isInteger(n) || n < 0) throw new RangeError(`bad oid ${dotted}`)
    return n
  })
  if (parts.length < 2) throw new RangeError(`bad oid ${dotted}`)

  const bytes: number[] = [parts[0] * 40 + parts[1]]
  for (let i = 2; i < parts.length; i++) {
    const chunk: number[] = []
    let v = parts[i]
    do {
      chunk.unshift(v & 0x7f)
      v >>>= 7
    } while (v > 0)
    for (let k = 0; k < chunk.length - 1; k++) chunk[k] |= 0x80
    bytes.push(...chunk)
  }
  return tlv(Tag.OID, new Uint8Array(bytes))
}

const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'

export function toBase64 (b: Uint8Array): string {
  let out = ''
  let i = 0
  for (; i + 2 < b.length; i += 3) {
    const n = (b[i] << 16) | (b[i + 1] << 8) | b[i + 2]
    out += B64[(n >> 18) & 63] + B64[(n >> 12) & 63] + B64[(n >> 6) & 63] + B64[n & 63]
  }
  const left = b.length - i
  if (left === 1) {
    const n = b[i] << 16
    out += B64[(n >> 18) & 63] + B64[(n >> 12) & 63] + '=='
  } else if (left === 2) {
    const n = (b[i] << 16) | (b[i + 1] << 8)
    out += B64[(n >> 18) & 63] + B64[(n >> 12) & 63] + B64[(n >> 6) & 63] + '='
  }
  return out
}

export function toBase64Url (b: Uint8Array): string {
  return toBase64(b).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

/** wrap in a pem block with 64 character lines */
export function toPem (b: Uint8Array, label: string): string {
  const body = toBase64(b)
  const lines: string[] = []
  for (let i = 0; i < body.length; i += 64) lines.push(body.slice(i, i + 64))
  return `-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----\n`
}
