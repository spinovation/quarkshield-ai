import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'crypto';
import bcrypt from 'bcryptjs';
import { hashPassword, verifyPassword, legacyHashAccepted, PBKDF2_ITERATIONS } from '../src/utils/password';
import {
  generateSecret, totpAt, verifyTotp, buildOtpauthUrl, base32Encode, base32Decode,
  encryptSecret, decryptSecret, secretNeedsReseal,
} from '../src/utils/twofactor';
import { seal, open, isSealed, needsReseal } from '../src/utils/secretbox';

const withEnv = async (vars: Record<string, string | undefined>, fn: () => unknown | Promise<unknown>) => {
  const old: Record<string, string | undefined> = {};
  for (const k of Object.keys(vars)) {
    old[k] = process.env[k];
    if (vars[k] === undefined) delete process.env[k]; else process.env[k] = vars[k];
  }
  try { await fn(); } finally {
    for (const k of Object.keys(old)) {
      if (old[k] === undefined) delete process.env[k]; else process.env[k] = old[k];
    }
  }
};

// ---- passwords ----

test('new passwords are stored as PBKDF2-HMAC-SHA-256 with a 128-bit salt', async () => {
  const h = await hashPassword('correct horse battery staple');
  const [scheme, iter, salt, key] = h.split('$');
  assert.equal(scheme, 'pbkdf2-sha256');
  assert.equal(Number(iter), PBKDF2_ITERATIONS);
  assert.equal(Buffer.from(salt, 'base64').length, 16);
  assert.equal(Buffer.from(key, 'base64').length, 32);
  assert.notEqual(h, await hashPassword('correct horse battery staple'), 'salt must be random');
});

test('a PBKDF2 hash verifies, and a wrong password does not', async () => {
  const h = await hashPassword('s3cret-Passw0rd');
  assert.deepEqual(await verifyPassword('s3cret-Passw0rd', h, null), { ok: true, needsUpgrade: false });
  assert.equal((await verifyPassword('s3cret-passw0rd', h, null)).ok, false);
  assert.equal((await verifyPassword('', h, null)).ok, false);
});

test('a PBKDF2 hash with too few iterations, or a malformed one, is refused', async () => {
  const salt = crypto.randomBytes(16);
  const weak = crypto.pbkdf2Sync('pw', salt, 1000, 32, 'sha256');
  assert.equal((await verifyPassword('pw', `pbkdf2-sha256$1000$${salt.toString('base64')}$${weak.toString('base64')}`, null)).ok, false);
  assert.equal((await verifyPassword('pw', 'pbkdf2-sha256$600000$only-three', null)).ok, false);
  assert.equal((await verifyPassword('pw', 'pbkdf2-sha256$abc$AAAA$AAAA', null)).ok, false);
  assert.equal((await verifyPassword('pw', 'pbkdf2-sha256$99999999999$AAAAAAAAAAAAAAAAAAAAAA==$AAAAAAAAAAAAAAAAAAAAAA==', null)).ok, false);
});

test('a PBKDF2 hash below the current iteration count verifies and asks for an upgrade', async () => {
  const salt = crypto.randomBytes(16);
  const key = crypto.pbkdf2Sync('pw', salt, 200_000, 32, 'sha256');
  const r = await verifyPassword('pw', `pbkdf2-sha256$200000$${salt.toString('base64')}$${key.toString('base64')}`, null);
  assert.deepEqual(r, { ok: true, needsUpgrade: true });
});

test('bcrypt and legacy sha256 hashes still verify and ask to be upgraded', async () => {
  await withEnv({ LEGACY_PASSWORD_HASH_UNTIL: undefined }, async () => {
    const b = await bcrypt.hash('old-password', 4);
    assert.deepEqual(await verifyPassword('old-password', b, null), { ok: true, needsUpgrade: true });
    assert.deepEqual(await verifyPassword('nope', b, null), { ok: false, needsUpgrade: false });
    const salt = 'abc123';
    const legacy = crypto.createHash('sha256').update('old-password' + salt).digest('hex');
    assert.deepEqual(await verifyPassword('old-password', legacy, salt), { ok: true, needsUpgrade: true });
  });
});

test('after the cut-off date old-format hashes are refused, PBKDF2 hashes are not', async () => {
  const b = await bcrypt.hash('old-password', 4);
  const p = await hashPassword('new-password');
  await withEnv({ LEGACY_PASSWORD_HASH_UNTIL: '2020-01-01' }, async () => {
    assert.equal(legacyHashAccepted(), false);
    assert.deepEqual(await verifyPassword('old-password', b, null), { ok: false, needsUpgrade: false, legacyExpired: true });
    assert.equal((await verifyPassword('new-password', p, null)).ok, true);
  });
  await withEnv({ LEGACY_PASSWORD_HASH_UNTIL: '2999-01-01' }, async () => {
    assert.equal((await verifyPassword('old-password', b, null)).ok, true);
  });
  await withEnv({ LEGACY_PASSWORD_HASH_UNTIL: 'not-a-date' }, () => {
    assert.equal(legacyHashAccepted(), true, 'a bad value must not lock everyone out');
  });
});

// ---- two-factor codes ----

test('TOTP matches the RFC 6238 SHA-1 test vectors (6 digits)', () => {
  const secret = base32Encode(Buffer.from('12345678901234567890', 'ascii'));
  const vectors: Array<[number, string]> = [
    [59, '287082'], [1111111109, '081804'], [1111111111, '050471'],
    [1234567890, '005924'], [2000000000, '279037'], [20000000000, '353130'],
  ];
  for (const [t, want] of vectors) assert.equal(totpAt(secret, t * 1000), want, `T=${t}`);
});

test('verifyTotp accepts the current code only', () => {
  const secret = generateSecret();
  const now = 1_800_000_000_000;
  const code = totpAt(secret, now)!;
  assert.equal(verifyTotp(code, secret, now), true);
  assert.equal(verifyTotp(` ${code.slice(0, 3)} ${code.slice(3)} `, secret, now), true, 'spaces are ignored');
  assert.equal(verifyTotp(code, secret, now + 5 * 60_000), totpAt(secret, now + 5 * 60_000) === code);
  assert.equal(verifyTotp('', secret, now), false);
  assert.equal(verifyTotp('12345', secret, now), false);
  assert.equal(verifyTotp('abcdef', secret, now), false);
  assert.equal(verifyTotp(code, 'not base32 !!', now), false);
  assert.equal(verifyTotp(code, 'MFRGG', now), false, 'a secret under 112 bits is refused');
});

test('generated secrets are 160-bit base32 and round-trip', () => {
  const s = generateSecret();
  assert.match(s, /^[A-Z2-7]{32}$/);
  assert.equal(base32Decode(s)!.length, 20);
  for (const n of [1, 2, 3, 4, 5, 14, 20, 33]) {
    const b = crypto.randomBytes(n);
    assert.deepEqual(base32Decode(base32Encode(b)), b);
  }
  assert.equal(base32Encode(Buffer.from('foobar')), 'MZXW6YTBOI');
  assert.equal(buildOtpauthUrl('JBSWY3DPEHPK3PXP', 'a@b.co'),
    'otpauth://totp/QuarkShield:a%40b.co?secret=JBSWY3DPEHPK3PXP&issuer=QuarkShield');
});

// ---- secrets at rest ----

const v1Record = (secret: string, plain: string): string => {
  const key = crypto.createHash('sha256').update(secret).digest();
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', key, iv);
  const enc = Buffer.concat([c.update(plain, 'utf8'), c.final()]);
  return `v1:${iv.toString('base64')}:${c.getAuthTag().toString('base64')}:${enc.toString('base64')}`;
};

test('new at-rest records are v2 and open again; tampering is detected', async () => {
  await withEnv({ CONNECTOR_ENC_KEY: 'k'.repeat(40), TWO_FACTOR_ENC_KEY: 't'.repeat(40) }, () => {
    const s = seal('vault-token-value');
    assert.ok(s.startsWith('v2:'));
    assert.equal(isSealed(s), true);
    assert.equal(needsReseal(s), false);
    assert.equal(open(s), 'vault-token-value');
    const parts = s.split(':');
    parts[3] = Buffer.from('tampered').toString('base64');
    assert.equal(open(parts.join(':')), null);
    assert.equal(open('plain text'), null);
    assert.equal(open(null), null);

    const t = encryptSecret('JBSWY3DPEHPK3PXP');
    assert.ok(t.startsWith('v2:'));
    assert.equal(decryptSecret(t), 'JBSWY3DPEHPK3PXP');
  });
});

test('records written before the change (v1) still open and are flagged for re-sealing', async () => {
  await withEnv({ CONNECTOR_ENC_KEY: 'k'.repeat(40), TWO_FACTOR_ENC_KEY: 't'.repeat(40) }, () => {
    const oldConn = v1Record('k'.repeat(40), 'azure-client-secret');
    assert.equal(open(oldConn), 'azure-client-secret');
    assert.equal(isSealed(oldConn), true);
    assert.equal(needsReseal(oldConn), true);
    const old2fa = v1Record('t'.repeat(40), 'JBSWY3DPEHPK3PXP');
    assert.equal(decryptSecret(old2fa), 'JBSWY3DPEHPK3PXP');
    assert.equal(secretNeedsReseal(old2fa), true);
  });
});

test('the two purposes use different keys even from one configured secret', async () => {
  await withEnv({ CONNECTOR_ENC_KEY: undefined, TWO_FACTOR_ENC_KEY: undefined, JWT_SECRET: 'j'.repeat(48), NODE_ENV: 'test' }, () => {
    const s = seal('x');
    assert.equal(open(s), 'x');
    assert.equal(decryptSecret(s), null, 'a connector record must not open with the two-factor key');
  });
});

test('in production a missing encryption secret is an error, never a built-in key', async () => {
  await withEnv({ CONNECTOR_ENC_KEY: undefined, TWO_FACTOR_ENC_KEY: undefined, JWT_SECRET: undefined, NODE_ENV: 'production' }, () => {
    assert.throws(() => seal('x'), /No encryption secret configured/);
    assert.equal(open(v1Record('dev-insecure-connector-key', 'x')), null);
  });
});
