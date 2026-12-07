// Live check that TrustedRouter's gateway is the published code running in a
// Google Confidential Space enclave, bound to the TLS connection we opened.
// A port of the GCP path of Lore-Hex/quill-cloud-proxy tools/verify-attestation.py.
import { createHash, createPublicKey, randomBytes, verify } from 'node:crypto'
import tls from 'node:tls'

export const GCP_ISSUER = 'https://confidentialcomputing.googleapis.com'
export const GCP_AUDIENCE = 'quill-cloud'
export const DEFAULT_HOST = 'api-us-central1.quillrouter.com'
export const RELEASE_URL = 'https://trustedrouter.com/trust/gcp-release.json'
const EXPORTER_LABEL = 'EXPORTER-Channel-Binding'
const EXPORTER_LENGTH = 32
const CLOCK_SKEW_SECONDS = 60

async function getJson(url, signal) {
  const response = await fetch(url, { signal, headers: { accept: 'application/json' } })
  if (!response.ok) throw new Error(`${url} returned HTTP ${response.status}`)
  return response.json()
}

function b64url(text) {
  return Buffer.from(text, 'base64url')
}

function decodeChunked(body) {
  const out = []
  let offset = 0
  for (;;) {
    const lineEnd = body.indexOf('\r\n', offset)
    if (lineEnd < 0) throw new Error('truncated chunked response')
    const size = parseInt(body.subarray(offset, lineEnd).toString('latin1').split(';')[0], 16)
    if (!Number.isFinite(size)) throw new Error('bad chunk size')
    if (size === 0) return Buffer.concat(out)
    out.push(body.subarray(lineEnd + 2, lineEnd + 2 + size))
    offset = lineEnd + 2 + size + 2
  }
}

// Fetch /attestation over one TLS 1.3 connection and capture that connection's
// certificate and RFC 9266 exporter, so the evidence can be tied to it.
function fetchEvidence(host, nonceHex, signal) {
  return new Promise((resolve, reject) => {
    const socket = tls.connect({ host, port: 443, servername: host, minVersion: 'TLSv1.3', ALPNProtocols: ['http/1.1'] })
    const chunks = []
    let session
    const abort = () => socket.destroy(new Error('aborted'))
    signal?.addEventListener('abort', abort, { once: true })
    socket.setTimeout(15000, () => socket.destroy(new Error(`timed out talking to ${host}`)))
    socket.once('secureConnect', () => {
      const cert = socket.getPeerCertificate(false)
      session = {
        protocol: socket.getProtocol(),
        certSha256: createHash('sha256').update(cert.raw).digest('hex'),
        exporterHex: socket.exportKeyingMaterial(EXPORTER_LENGTH, EXPORTER_LABEL).toString('hex'),
      }
      socket.write(`GET /attestation?nonce=${nonceHex} HTTP/1.1\r\nHost: ${host}\r\nUser-Agent: dsh-trustedrouter\r\nAccept: */*\r\nConnection: close\r\n\r\n`)
    })
    socket.on('data', (chunk) => chunks.push(chunk))
    socket.once('error', reject)
    socket.once('close', () => {
      signal?.removeEventListener('abort', abort)
      if (!session) return reject(new Error(`no TLS session with ${host}`))
      const raw = Buffer.concat(chunks)
      const split = raw.indexOf('\r\n\r\n')
      if (split < 0) return reject(new Error('malformed HTTP response'))
      const head = raw.subarray(0, split).toString('latin1')
      const status = Number(head.split(' ')[1])
      let body = raw.subarray(split + 4)
      if (/\r\ntransfer-encoding:\s*chunked/i.test(head)) body = decodeChunked(body)
      if (status !== 200) return reject(new Error(`/attestation returned HTTP ${status}`))
      resolve({ ...session, token: body.toString('latin1').trim() })
    })
  })
}

async function verifySignature(token, signal) {
  const [h, p, s] = token.split('.')
  if (!h || !p || !s) throw new Error('attestation is not a JWT')
  const header = JSON.parse(b64url(h).toString('utf8'))
  if (header.alg !== 'RS256') throw new Error(`unexpected JWT alg ${header.alg}`)
  const issuerConfig = await getJson(`${GCP_ISSUER}/.well-known/openid-configuration`, signal)
  if (typeof issuerConfig.jwks_uri !== 'string' || !issuerConfig.jwks_uri.startsWith('https://')) throw new Error('issuer has no https jwks_uri')
  const jwks = await getJson(issuerConfig.jwks_uri, signal)
  const jwk = (jwks.keys ?? []).find((key) => key.kid === header.kid)
  if (!jwk || jwk.kty !== 'RSA') throw new Error(`signing key ${header.kid} not in Google's published keys`)
  const ok = verify('RSA-SHA256', Buffer.from(`${h}.${p}`), createPublicKey({ key: jwk, format: 'jwk' }), b64url(s))
  if (!ok) throw new Error('JWT signature does not verify')
  return JSON.parse(b64url(p).toString('utf8'))
}

/** Run every check; never throws for a failed check, only reports it. */
export async function attest({ host = DEFAULT_HOST, signal } = {}) {
  const checks = []
  const check = (name, ok, detail) => { checks.push({ name, ok: Boolean(ok), detail }); return ok }
  const result = { host, verified: false, checks }
  try {
    const release = await getJson(RELEASE_URL, signal)
    const accepted = new Set((release.accepted_image_digests ?? [release.image_digest]).filter(Boolean).map((d) => d.toLowerCase()))
    const nonceHex = randomBytes(32).toString('hex')
    const evidence = await fetchEvidence(host, nonceHex, signal)
    check('TLS 1.3 connection', evidence.protocol === 'TLSv1.3', evidence.protocol)
    const claims = await verifySignature(evidence.token, signal)
    check('Signed by Google Confidential Space', true, GCP_ISSUER)
    check('Issuer', claims.iss === GCP_ISSUER, claims.iss)
    const audiences = Array.isArray(claims.aud) ? claims.aud : [claims.aud]
    check('Audience', audiences.includes(GCP_AUDIENCE), audiences.join(', '))
    const now = Date.now() / 1000
    check('Token is current', claims.exp + CLOCK_SKEW_SECONDS > now && (claims.nbf ?? 0) - CLOCK_SKEW_SECONDS < now, `expires ${new Date(claims.exp * 1000).toISOString()}`)
    const nonces = (claims.eat_nonce ?? []).map((n) => String(n).toLowerCase())
    check('Fresh nonce we sent is in the evidence', nonces.includes(nonceHex), nonceHex.slice(0, 16))
    check('Bound to this TLS session (exporter)', nonces.includes(evidence.exporterHex), evidence.exporterHex.slice(0, 16))
    check('Bound to the certificate we were served', nonces.includes(evidence.certSha256), evidence.certSha256.slice(0, 16))
    check('Debugging disabled', !/^(enabled|enable|true|1|debug)$/i.test(String(claims.dbgstat ?? '')), claims.dbgstat)
    check('Runs in Confidential Space', claims.swname === 'CONFIDENTIAL_SPACE', `${claims.swname} on ${claims.hwmodel}`)
    const digest = String(claims.submods?.container?.image_digest ?? '').toLowerCase()
    check('Image is a published release', accepted.has(digest), digest)
    Object.assign(result, {
      image_digest: digest,
      hardware: claims.hwmodel,
      source_commit: release.source_commit,
      source_repo: release.source_repo,
      release_url: RELEASE_URL,
    })
  } catch (error) {
    check('Attestation could be completed', false, error instanceof Error ? error.message : String(error))
  }
  result.verified = checks.length > 0 && checks.every((c) => c.ok)
  return result
}

export function summarize(result) {
  const lines = [`TrustedRouter gateway attestation for ${result.host}: ${result.verified ? 'VERIFIED' : 'NOT VERIFIED'}`]
  for (const c of result.checks) lines.push(`${c.ok ? '✓' : '✗'} ${c.name}${c.detail ? ` (${c.detail})` : ''}`)
  if (result.source_commit) lines.push(`Source: ${result.source_repo} at ${result.source_commit}`)
  lines.push('This proves the gateway hop. Upstream privacy comes from the route you choose, such as trustedrouter/trusted.')
  return lines.join('\n')
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const result = await attest({ host: process.argv[2] })
  console.log(summarize(result))
  process.exitCode = result.verified ? 0 : 1
}
