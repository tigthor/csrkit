import {
  seq, set, tlv, oid, integer, bitString, utf8, ia5, context, concat,
  nullValue, toPem, toBase64Url, Tag
} from './der.js'

export { toPem, toBase64, toBase64Url } from './der.js'

export class CsrError extends Error {
  constructor (message: string, readonly code: CsrCode) {
    super(message)
    this.name = 'CsrError'
  }
}

export type CsrCode = 'NO_NAMES' | 'BAD_NAME' | 'BAD_KEY' | 'UNSUPPORTED'

// the relative distinguished name attributes people actually set
const DN_OIDS: Record<string, string> = {
  CN: '2.5.4.3',
  C: '2.5.4.6',
  L: '2.5.4.7',
  ST: '2.5.4.8',
  O: '2.5.4.10',
  OU: '2.5.4.11',
  E: '1.2.840.113549.1.9.1'
}

const OID_EXTENSION_REQUEST = '1.2.840.113549.1.9.14'
const OID_SUBJECT_ALT_NAME = '2.5.29.17'

export interface Subject {
  /** common name. defaults to the first dns name */
  CN?: string
  C?: string
  ST?: string
  L?: string
  O?: string
  OU?: string
  E?: string
}

export interface CsrOptions {
  /** the names the certificate is for. these become the subjectAltName */
  names: string[]
  /** optional distinguished name fields */
  subject?: Subject
  /** a key pair from crypto.subtle. ecdsa p-256/384 or rsassa-pkcs1 */
  keys: CryptoKeyPair
}

export interface Csr {
  der: Uint8Array
  pem: string
  /** base64url with no padding, which is the shape acme wants */
  base64url: string
}

const SIG_OIDS: Record<string, string> = {
  'P-256': '1.2.840.10045.4.3.2', // ecdsa-with-SHA256
  'P-384': '1.2.840.10045.4.3.3', // ecdsa-with-SHA384
  'P-521': '1.2.840.10045.4.3.4', // ecdsa-with-SHA512
  'RSASSA-PKCS1-v1_5-SHA-256': '1.2.840.113549.1.1.11',
  'RSASSA-PKCS1-v1_5-SHA-384': '1.2.840.113549.1.1.12',
  'RSASSA-PKCS1-v1_5-SHA-512': '1.2.840.113549.1.1.13'
}

/**
 * build and sign a pkcs#10 certificate signing request.
 *
 * every name goes in the subjectAltName, because that is the only place
 * modern clients look. the common name is set too, for anything old
 */
export async function createCsr (opts: CsrOptions): Promise<Csr> {
  const names = opts.names ?? []
  if (names.length === 0) throw new CsrError('a csr needs at least one name', 'NO_NAMES')
  for (const n of names) checkName(n)

  const { keys } = opts
  if (!keys?.privateKey || !keys?.publicKey) throw new CsrError('keys.privateKey and keys.publicKey are required', 'BAD_KEY')

  const alg = keys.privateKey.algorithm as EcKeyGenParams & RsaHashedKeyGenParams
  const { sigOid, sign } = signerFor(alg)

  // subject
  const subject = { CN: names[0], ...opts.subject }
  const rdns: Uint8Array[] = []
  for (const [field, value] of Object.entries(subject)) {
    if (value === undefined || value === '') continue
    const id = DN_OIDS[field]
    if (!id) throw new CsrError(`unknown subject field ${field}`, 'BAD_NAME')
    rdns.push(set(seq(oid(id), field === 'E' ? ia5(value) : utf8(value))))
  }

  const spki = new Uint8Array(await crypto.subtle.exportKey('spki', keys.publicKey))

  // subjectAltName, every name as a dNSName [2]
  const san = seq(...names.map((n) => context(2, new TextEncoder().encode(n), false)))
  const extensions = seq(seq(oid(OID_SUBJECT_ALT_NAME), tlv(Tag.OCTET_STRING, san)))
  const attributes = context(0, seq(oid(OID_EXTENSION_REQUEST), set(extensions)))

  const info = seq(
    integer(0), // version 1
    seq(...rdns),
    spki,       // already a complete SubjectPublicKeyInfo
    attributes
  )

  const signature = new Uint8Array(await sign(keys.privateKey, info))
  const der = seq(info, seq(oid(sigOid), ...(isRsa(alg) ? [nullValue()] : [])), bitString(signature))

  return {
    der,
    pem: toPem(der, 'CERTIFICATE REQUEST'),
    base64url: toBase64Url(der)
  }
}

function isRsa (alg: { name: string }): boolean {
  return alg.name.startsWith('RSA')
}

function signerFor (alg: EcKeyGenParams & RsaHashedKeyGenParams): {
  sigOid: string
  sign: (key: CryptoKey, data: Uint8Array) => Promise<ArrayBuffer>
} {
  if (alg.name === 'ECDSA') {
    const curve = alg.namedCurve
    const sigOid = SIG_OIDS[curve]
    if (!sigOid) throw new CsrError(`unsupported curve ${curve}`, 'UNSUPPORTED')
    const hash = curve === 'P-256' ? 'SHA-256' : curve === 'P-384' ? 'SHA-384' : 'SHA-512'
    return {
      sigOid,
      // webcrypto gives r||s, but x.509 wants a der SEQUENCE of two integers
      sign: async (key, data) => {
        const raw = new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash }, key, data as BufferSource))
        return toDerSignature(raw).buffer as ArrayBuffer
      }
    }
  }

  if (alg.name === 'RSASSA-PKCS1-v1_5') {
    const hash = (alg.hash as { name: string }).name
    const sigOid = SIG_OIDS[`RSASSA-PKCS1-v1_5-${hash}`]
    if (!sigOid) throw new CsrError(`unsupported rsa hash ${hash}`, 'UNSUPPORTED')
    return {
      sigOid,
      sign: async (key, data) => crypto.subtle.sign('RSASSA-PKCS1-v1_5', key, data as BufferSource)
    }
  }

  throw new CsrError(`unsupported key algorithm ${alg.name}`, 'UNSUPPORTED')
}

/** r||s to SEQUENCE { INTEGER r, INTEGER s } */
function toDerSignature (raw: Uint8Array): Uint8Array {
  const half = raw.length / 2
  return seq(derInt(raw.subarray(0, half)), derInt(raw.subarray(half)))
}

function derInt (b: Uint8Array): Uint8Array {
  let i = 0
  while (i < b.length - 1 && b[i] === 0) i++ // strip leading zeros
  const trimmed = b.subarray(i)
  // a high bit would read as a negative number
  const body = trimmed[0] & 0x80 ? concat([new Uint8Array([0]), trimmed]) : trimmed
  return tlv(Tag.INTEGER, body)
}

function checkName (name: string): void {
  if (typeof name !== 'string' || name.length === 0) {
    throw new CsrError('a name cannot be empty', 'BAD_NAME')
  }
  if (name.length > 253) throw new CsrError(`${name.slice(0, 30)}... is longer than 253 characters`, 'BAD_NAME')
  if (name.includes(' ') || name.includes('\n') || name.includes('\0')) {
    throw new CsrError(`${JSON.stringify(name)} has whitespace in it`, 'BAD_NAME')
  }
  for (let i = 0; i < name.length; i++) {
    const c = name.charCodeAt(i)
    if (c > 127) throw new CsrError(`${JSON.stringify(name)} is not ascii, punycode it first`, 'BAD_NAME')
  }
  for (const label of name.split('.')) {
    if (label === '' && name.endsWith('.')) continue
    if (label.length === 0) throw new CsrError(`${JSON.stringify(name)} has an empty label`, 'BAD_NAME')
    if (label.length > 63) throw new CsrError(`${JSON.stringify(name)} has a label over 63 characters`, 'BAD_NAME')
    // a wildcard is only legal as the whole leftmost label
    if (label.includes('*') && label !== '*') {
      throw new CsrError(`${JSON.stringify(name)} has a partial wildcard`, 'BAD_NAME')
    }
  }
  if (name.lastIndexOf('*') > 0) {
    throw new CsrError(`${JSON.stringify(name)} has a wildcard that is not leftmost`, 'BAD_NAME')
  }
}

/** a key pair suitable for a certificate. p-256 unless you ask otherwise */
export async function generateKeys (
  algorithm: 'P-256' | 'P-384' | 'RSA-2048' | 'RSA-4096' = 'P-256'
): Promise<CryptoKeyPair> {
  if (algorithm.startsWith('RSA')) {
    const bits = algorithm === 'RSA-4096' ? 4096 : 2048
    return await crypto.subtle.generateKey(
      {
        name: 'RSASSA-PKCS1-v1_5',
        modulusLength: bits,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: 'SHA-256'
      },
      true,
      ['sign', 'verify']
    ) as CryptoKeyPair
  }
  return await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: algorithm },
    true,
    ['sign', 'verify']
  ) as CryptoKeyPair
}

/** the private key as pkcs#8 pem, to keep alongside the certificate */
export async function privateKeyPem (keys: CryptoKeyPair): Promise<string> {
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', keys.privateKey))
  return toPem(pkcs8, 'PRIVATE KEY')
}
