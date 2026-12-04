import { test } from 'node:test';
import assert from 'node:assert/strict';
import { gradeJwks, Jwk } from '../src/lib/jwksProbe';

// base64url RSA modulus of a given bit length (no leading zero byte).
const rsaN = (bits: number): string => Buffer.alloc(bits / 8, 1).toString('base64url');

const RS256_2048: Jwk = { kty: 'RSA', alg: 'RS256', n: rsaN(2048), kid: 'rsa-1', use: 'sig' };
const RS256_1024: Jwk = { kty: 'RSA', alg: 'RS256', n: rsaN(1024), kid: 'rsa-weak' };
const ES256: Jwk = { kty: 'EC', crv: 'P-256', alg: 'ES256', kid: 'ec-1' };
const EDDSA: Jwk = { kty: 'OKP', crv: 'Ed25519', alg: 'EdDSA', kid: 'ed-1' };
const MLDSA: Jwk = { kty: 'AKP', alg: 'ML-DSA-65', kid: 'pq-1' };
const ENC_KEY: Jwk = { kty: 'RSA', alg: 'RSA-OAEP', n: rsaN(2048), kid: 'enc', use: 'enc' };

test('an RS256 (RSA-2048) signing key is measured, classical and flagged forgeable', () => {
  const r = gradeJwks([RS256_2048], { issuer: 'https://idp.example' });
  assert.equal(r.measured, true);
  assert.equal(r.keyCount, 1);
  assert.equal(r.keys[0].algorithmLabel, 'RSA');
  assert.equal(r.keys[0].keyBits, 2048);
  assert.equal(r.keys[0].status, 'acceptable'); // RSA-2048 = 112-bit, approved-with-sunset
  assert.equal(r.keys[0].pqSignature, false);
  assert.match(r.summary, /mint a valid identity token|forgeable/i);
});

test('an ES256 (ECDSA P-256) signing key grades classical, not PQ', () => {
  const r = gradeJwks([ES256]);
  assert.equal(r.measured, true);
  assert.equal(r.keys[0].keyBits, 256);
  assert.equal(r.keys[0].pqSignature, false);
  assert.ok(['acceptable', 'approved'].includes(r.keys[0].status));
});

test('an EdDSA (Ed25519) signing key is measured and classical', () => {
  const r = gradeJwks([EDDSA]);
  assert.equal(r.measured, true);
  assert.equal(r.keys[0].pqSignature, false);
  assert.notEqual(r.keys[0].status, 'unknown');
});

test('an ML-DSA signing key is post-quantum', () => {
  const r = gradeJwks([MLDSA]);
  assert.equal(r.measured, true);
  assert.equal(r.keys[0].status, 'pq_approved');
  assert.equal(r.keys[0].pqSignature, true);
  assert.equal(r.pqAll, true);
  assert.match(r.summary, /quantum-safe/i);
});

test('encryption-use keys are skipped (they do not sign tokens)', () => {
  const r = gradeJwks([ENC_KEY]);
  assert.equal(r.measured, false, 'only an enc key → nothing to grade');
  assert.equal(r.keyCount, 0);
});

test('keys are ordered weakest-first and the set takes its weakest key\'s verdict', () => {
  // mix a PQ key, an acceptable RSA-2048 and a disallowed RSA-1024
  const r = gradeJwks([MLDSA, RS256_2048, RS256_1024]);
  assert.equal(r.keyCount, 3);
  assert.equal(r.keys[0].status, 'disallowed', 'worst key first');
  assert.equal(r.keys[0].kid, 'rsa-weak');
  assert.equal(r.worstStatus, 'disallowed');
  assert.equal(r.anyPq, true);
  assert.equal(r.pqAll, false);
});

test('an empty / unreadable JWKS is an honest unknown, never throws', () => {
  assert.equal(gradeJwks([]).measured, false);
  assert.equal(gradeJwks(null).measured, false);
  assert.equal(gradeJwks(undefined).worstStatus, 'unknown');
  assert.equal(gradeJwks([{ kty: 'WAT' } as Jwk]).keys[0].status, 'unknown');
});
