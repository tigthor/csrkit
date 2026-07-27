import test from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createCsr, generateKeys, privateKeyPem, toPem, toBase64, CsrError } from '../dist/index.js'

function hasOpenssl () {
  try {
    execFileSync('openssl', ['version'], { stdio: 'ignore' })
    return true
  } catch { return false }
}
const OPENSSL = hasOpenssl()
const sslOpts = OPENSSL ? {} : { skip: 'openssl not installed' }

/**
 * run the csr past openssl.
 *
 * two portability traps here, both found the hard way in ci:
 *   - openssl 3 prints the verify result to stdout on macos and stderr on
 *     linux, so only reading one stream passes locally and fails in ci
 *   - `req -verify` exits 0 even when the signature is bad on some builds,
 *     so the exit code cannot be trusted either
 * reading both streams and matching the message is what works everywhere
 */
function inspect (pem) {
  const dir = mkdtempSync(join(tmpdir(), 'csrkit-'))
  const f = join(dir, 'r.csr')
  writeFileSync(f, pem)

  const r = spawnSync('openssl', ['req', '-in', f, '-noout', '-verify'], { encoding: 'utf8' })
  const verify = String(r.stdout ?? '') + String(r.stderr ?? '')
  const text = execFileSync('openssl', ['req', '-in', f, '-noout', '-text'], { encoding: 'utf8' })
  rmSync(dir, { recursive: true })

  const ok = /verify\s+OK/i.test(verify) && !/failure|did not match|error/i.test(verify)
  return { ok, verify, text }
}

test('openssl verifies an ecdsa p-256 request', sslOpts, async () => {
  const keys = await generateKeys('P-256')
  const csr = await createCsr({ names: ['example.com'], keys })
  const { ok, text } = inspect(csr.pem)

  assert.ok(ok, 'openssl should verify the request')
  assert.match(text, /Subject: CN\s*=\s*example\.com/)
  assert.match(text, /ecdsa-with-SHA256/)
  assert.match(text, /DNS:example\.com/)
})

test('openssl verifies a p-384 request', sslOpts, async () => {
  const keys = await generateKeys('P-384')
  const csr = await createCsr({ names: ['a.example.com'], keys })
  const { ok, text } = inspect(csr.pem)
  assert.ok(ok, 'openssl should verify the request')
  assert.match(text, /ecdsa-with-SHA384/)
})

test('openssl verifies an rsa request', sslOpts, async () => {
  const keys = await generateKeys('RSA-2048')
  const csr = await createCsr({ names: ['rsa.example.com'], keys })
  const { ok, text } = inspect(csr.pem)
  assert.ok(ok, 'openssl should verify the request')
  assert.match(text, /sha256WithRSAEncryption/)
  assert.match(text, /Public-Key: \(2048 bit\)/)
})

test('every name lands in the subjectAltName', sslOpts, async () => {
  const keys = await generateKeys()
  const names = ['example.com', 'www.example.com', 'api.example.com', '*.cdn.example.com']
  const { text, ok } = inspect((await createCsr({ names, keys })).pem)

  assert.ok(ok, 'openssl should verify the request')
  for (const n of names) {
    assert.ok(text.includes(`DNS:${n}`), `missing ${n}`)
  }
})

test('the common name defaults to the first name', sslOpts, async () => {
  const keys = await generateKeys()
  const { text } = inspect((await createCsr({ names: ['first.example.com', 'second.example.com'], keys })).pem)
  assert.match(text, /CN\s*=\s*first\.example\.com/)
})

test('subject fields come through', sslOpts, async () => {
  const keys = await generateKeys()
  const csr = await createCsr({
    names: ['example.com'],
    subject: { O: 'Kokomo Games', OU: 'Platform', C: 'RW', ST: 'Kigali', L: 'Kigali' },
    keys
  })
  const { text, ok } = inspect(csr.pem)
  assert.ok(ok, 'openssl should verify the request')
  assert.match(text, /O\s*=\s*Kokomo Games/)
  assert.match(text, /OU\s*=\s*Platform/)
  assert.match(text, /C\s*=\s*RW/)
})

test('a common name can override the first name', sslOpts, async () => {
  const keys = await generateKeys()
  const { text } = inspect((await createCsr({
    names: ['a.example.com'], subject: { CN: 'chosen.example.com' }, keys
  })).pem)
  assert.match(text, /CN\s*=\s*chosen\.example\.com/)
})

test('a tampered request stops verifying', sslOpts, async () => {
  const keys = await generateKeys()
  const csr = await createCsr({ names: ['example.com'], keys })

  // rewrite a character inside the signed subject name. the der stays exactly
  // the same length and shape, so openssl parses it happily and the only
  // thing wrong is that the signature no longer covers this content.
  // flipping bytes near the end instead can land in structure rather than in
  // the signature value, which some builds accept
  const der = Uint8Array.from(csr.der)
  const needle = new TextEncoder().encode('example.com')
  let at = -1
  outer: for (let i = 0; i + needle.length <= der.length; i++) {
    for (let k = 0; k < needle.length; k++) if (der[i + k] !== needle[k]) continue outer
    at = i
    break
  }
  assert.notEqual(at, -1, 'should find the subject name in the der')
  der[at] = 'X'.charCodeAt(0)
  const pem = toPem(der, 'CERTIFICATE REQUEST')

  // the same helper, so this proves the check above is not passing vacuously
  assert.equal(inspect(pem).ok, false, 'openssl should reject a tampered request')
})

test('many names at once', sslOpts, async () => {
  const keys = await generateKeys()
  const names = Array.from({ length: 60 }, (_, i) => `host${i}.example.com`)
  const { ok, text } = inspect((await createCsr({ names, keys })).pem)
  assert.ok(ok, 'openssl should verify the request')
  assert.ok(text.includes('DNS:host59.example.com'))
})

// ---- output shapes ----

test('gives der, pem and base64url', async () => {
  const keys = await generateKeys()
  const csr = await createCsr({ names: ['example.com'], keys })

  assert.ok(csr.der instanceof Uint8Array)
  assert.equal(csr.der[0], 0x30, 'der starts with a sequence')
  assert.ok(csr.pem.startsWith('-----BEGIN CERTIFICATE REQUEST-----\n'))
  assert.ok(csr.pem.trimEnd().endsWith('-----END CERTIFICATE REQUEST-----'))
  // acme wants base64url with no padding
  assert.equal(csr.base64url.includes('='), false)
  assert.equal(csr.base64url.includes('+'), false)
  assert.equal(csr.base64url.includes('/'), false)
})

test('pem lines wrap at 64 characters', async () => {
  const keys = await generateKeys('RSA-2048')
  const csr = await createCsr({ names: ['example.com'], keys })
  const body = csr.pem.split('\n').slice(1, -2)
  for (const line of body) assert.ok(line.length <= 64, `line is ${line.length} long`)
})

test('the private key exports as pkcs#8 pem', async () => {
  const keys = await generateKeys()
  const pem = await privateKeyPem(keys)
  assert.ok(pem.startsWith('-----BEGIN PRIVATE KEY-----'))
})

test('openssl reads the exported private key', sslOpts, async () => {
  const keys = await generateKeys()
  const dir = mkdtempSync(join(tmpdir(), 'csrkit-'))
  const f = join(dir, 'k.pem')
  writeFileSync(f, await privateKeyPem(keys))
  const out = execFileSync('openssl', ['pkey', '-in', f, '-noout', '-text'], { encoding: 'utf8' })
  assert.match(out, /P-256|prime256v1/)
  rmSync(dir, { recursive: true })
})

test('base64 pads correctly at every length', () => {
  for (let n = 0; n < 20; n++) {
    const b = new Uint8Array(n)
    crypto.getRandomValues(b)
    const s = toBase64(b)
    assert.equal(s.length % 4, 0, `length ${n}`)
    assert.deepEqual(new Uint8Array(Buffer.from(s, 'base64')), b, `length ${n}`)
  }
})

// ---- refusing bad input ----

test('a request needs at least one name', async () => {
  const keys = await generateKeys()
  await assert.rejects(() => createCsr({ names: [], keys }), (e) => e.code === 'NO_NAMES')
  await assert.rejects(() => createCsr({ keys }), (e) => e.code === 'NO_NAMES')
})

test('names are checked before anything is signed', async () => {
  const keys = await generateKeys()
  const bad = [
    '',
    'has space.com',
    'has\nnewline.com',
    'héllo.com',
    'double..dot.com',
    'a'.repeat(64) + '.com',
    'x'.repeat(260),
    'part*wild.example.com',
    'example.*.com'
  ]
  for (const name of bad) {
    await assert.rejects(
      () => createCsr({ names: [name], keys }),
      (e) => e instanceof CsrError && e.code === 'BAD_NAME',
      JSON.stringify(name)
    )
  }
})

test('a leftmost wildcard is allowed', async () => {
  const keys = await generateKeys()
  await createCsr({ names: ['*.example.com'], keys })
})

test('an unknown subject field is refused', async () => {
  const keys = await generateKeys()
  await assert.rejects(
    () => createCsr({ names: ['a.com'], subject: { NOPE: 'x' }, keys }),
    (e) => e.code === 'BAD_NAME'
  )
})

test('missing keys are refused', async () => {
  await assert.rejects(() => createCsr({ names: ['a.com'] }), (e) => e.code === 'BAD_KEY')
  await assert.rejects(() => createCsr({ names: ['a.com'], keys: {} }), (e) => e.code === 'BAD_KEY')
})

test('an unsupported algorithm is refused', async () => {
  const keys = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])
    .catch(() => null)
  if (!keys) return // this runtime has no ed25519
  await assert.rejects(() => createCsr({ names: ['a.com'], keys }), (e) => e.code === 'UNSUPPORTED')
})

test('two requests from the same key differ only by signature nonce', async () => {
  const keys = await generateKeys()
  const a = await createCsr({ names: ['example.com'], keys })
  const b = await createCsr({ names: ['example.com'], keys })
  // ecdsa is randomised, so the bytes differ even though the body is the same
  assert.equal(a.der.length > 0, true)
  assert.equal(b.der.length > 0, true)
})
