/**
 * Signed requests from CLM devices (helpers and runners).
 *
 * A device signs every request with its own Ed25519 key, using HTTP Message Signatures
 * (RFC 9421). Only one form is accepted, the one agent/clm/device.go produces:
 *
 *   Content-Digest:  sha-256=:<base64 SHA-256 of the body>:
 *   Signature-Input: sig1=("@method" "@path" "@query" "content-digest");created=<unix time>;
 *                    keyid="<key thumbprint>";nonce="<random>";alg="ed25519";tag="quarkshield-clm"
 *   Signature:       sig1=:<base64 signature>:
 *
 * A fleet token, licence key, service token or user session never authorizes a device
 * route. Both sides are tested against agent/clm/testdata/vectors.json.
 */
import crypto from 'crypto';
import { ClmError, keyId } from './clmAuthority';

export const REQUEST_MAX_SKEW_MS = 5 * 60 * 1000;

const SIG_INPUT_RE = /^sig1=(\("@method" "@path" "@query" "content-digest"\);created=([0-9]{10});keyid="([0-9a-f]{64})";nonce="([A-Za-z0-9_-]{16,64})";alg="ed25519";tag="quarkshield-clm")$/;
const SIG_VALUE_RE = /^sig1=:([A-Za-z0-9+/]{86}==):$/;
const DIGEST_RE = /^sha-256=:([A-Za-z0-9+/]{43}=):$/;
const METHOD_RE = /^(GET|POST|PUT|DELETE)$/;
const PATH_RE = /^\/[A-Za-z0-9._~/-]{0,512}$/;
const QUERY_RE = /^[A-Za-z0-9._~=&%-]{0,512}$/;

export interface SignedHeaders { contentDigest: string; signatureInput: string; signature: string }
export interface SignedTarget { method: string; path: string; query: string; body: Buffer }

const refuse = (msg: string): never => { throw new ClmError(msg); };
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

const contentDigest = (body: Buffer) => `sha-256=:${crypto.createHash('sha256').update(body).digest('base64')}:`;

const matchInput = (h: SignedHeaders): RegExpExecArray => {
  const m = SIG_INPUT_RE.exec(h.signatureInput || '');
  if (!m) return refuse(h.signatureInput ? 'the signature input is not in the accepted form' : 'the request is not signed');
  return m;
};

/** The key thumbprint a request claims. It proves nothing until verifyRequest succeeds. */
export const requestKeyId = (h: SignedHeaders): string => matchInput(h)[3];

/**
 * Checks a signed request against a device's raw public key and returns its nonce.
 * The caller must also refuse a nonce it has already seen from this device.
 */
export const verifyRequest = (rawPublicKey: Buffer, t: SignedTarget, h: SignedHeaders, now: Date): string => {
  const m = matchInput(h);
  const [, params, created, claimedKey, nonce] = m;
  if (!METHOD_RE.test(t.method) || !PATH_RE.test(t.path) || !QUERY_RE.test(t.query)) {
    refuse('the request method, path or query is not in the accepted form');
  }
  if (claimedKey !== keyId(rawPublicKey)) refuse('the request is signed by a different key');
  if (Math.abs(now.getTime() - Number(created) * 1000) > REQUEST_MAX_SKEW_MS) refuse('the request time is too far from the server clock');
  if (!DIGEST_RE.test(h.contentDigest || '') || h.contentDigest !== contentDigest(t.body)) refuse('the content digest does not match the body');
  const sm = SIG_VALUE_RE.exec(h.signature || '');
  if (!sm) return refuse('the signature is not in the accepted form');
  const base = `"@method": ${t.method}\n"@path": ${t.path}\n"@query": ?${t.query}\n"content-digest": ${h.contentDigest}\n"@signature-params": ${params}`;
  let ok = false;
  try {
    const key = crypto.createPublicKey({ key: Buffer.concat([ED25519_SPKI_PREFIX, rawPublicKey]), format: 'der', type: 'spki' });
    ok = crypto.verify(null, Buffer.from(base), key, Buffer.from(sm[1], 'base64'));
  } catch { ok = false; }
  if (!ok) refuse('the request signature does not match');
  return nonce;
};
