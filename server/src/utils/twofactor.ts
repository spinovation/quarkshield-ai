import crypto from 'crypto';
import { atRestKeys, sealWith, openWith, needsReseal } from './atRestKey';

/**
 * TOTP two-factor authentication helpers (RFC 6238 over RFC 4226).
 *
 * The code computation and the secret generation use node:crypto only, so they run
 * in the platform's cryptographic module. Parameters are the authenticator-app
 * defaults: HMAC-SHA-1, 6 digits, 30-second step, 160-bit secret. HMAC-SHA-1 is
 * still an approved MAC; the 160-bit key is above the 112-bit minimum.
 *
 * Secrets are encrypted at rest with AES-256-GCM under a key derived from
 * TWO_FACTOR_ENC_KEY. Recovery codes are stored only as hashes.
 */

const keys = atRestKeys('two-factor', ['TWO_FACTOR_ENC_KEY', 'JWT_SECRET'], 'dev-insecure-2fa-key');

const TOTP_STEP_SECONDS = 30;
const TOTP_DIGITS = 6;
const SECRET_BYTES = 20;
// Steps accepted either side of the current one. 1 (= ±30s) tolerates the clock
// skew between the user's phone and the server, and a code typed as a 30s window
// rolls over, so a correct code is not rejected during enrolment or login. This is
// the usual authenticator-app default; the extra accepted window is still only 90s.
const TOTP_WINDOW = 1;

const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export const base32Encode = (buf: Buffer): string => {
  let bits = 0, value = 0, out = '';
  for (const byte of buf) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += B32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
    value &= (1 << bits) - 1; // keep only the unread bits so the accumulator cannot overflow
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
};

export const base32Decode = (s: string): Buffer | null => {
  const clean = (s || '').toUpperCase().replace(/[\s=-]/g, '');
  if (!clean) return null;
  let bits = 0, value = 0;
  const out: number[] = [];
  for (const ch of clean) {
    const idx = B32.indexOf(ch);
    if (idx < 0) return null;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
    value &= (1 << bits) - 1;
  }
  return Buffer.from(out);
};

/** A new 160-bit secret, base32 (32 characters, no padding). */
export const generateSecret = (): string => base32Encode(crypto.randomBytes(SECRET_BYTES));

export const buildOtpauthUrl = (secret: string, account: string, issuer = 'QuarkShield'): string =>
  `otpauth://totp/${encodeURIComponent(issuer)}:${encodeURIComponent(account)}` +
  `?secret=${encodeURIComponent(secret)}&issuer=${encodeURIComponent(issuer)}`;

/** The TOTP code for a secret at a time (exported for tests). */
export const totpAt = (secret: string, timeMs: number): string | null => {
  const key = base32Decode(secret);
  // 14 bytes = 112 bits, the smallest HMAC key an approved-mode module accepts.
  if (!key || key.length < 14) return null;
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(timeMs / 1000 / TOTP_STEP_SECONDS)));
  const mac = crypto.createHmac('sha1', key).update(counter).digest();
  const offset = mac[mac.length - 1] & 0x0f;
  const bin = ((mac[offset] & 0x7f) << 24) | (mac[offset + 1] << 16) | (mac[offset + 2] << 8) | mac[offset + 3];
  return String(bin % 10 ** TOTP_DIGITS).padStart(TOTP_DIGITS, '0');
};

export const verifyTotp = (token: string, secret: string, nowMs: number = Date.now()): boolean => {
  try {
    const clean = (token || '').replace(/\s/g, '');
    if (!/^\d{6}$/.test(clean)) return false;
    let ok = false;
    for (let w = -TOTP_WINDOW; w <= TOTP_WINDOW; w++) {
      const want = totpAt(secret, nowMs + w * TOTP_STEP_SECONDS * 1000);
      if (want && crypto.timingSafeEqual(Buffer.from(want), Buffer.from(clean))) ok = true;
    }
    return ok;
  } catch {
    return false;
  }
};

export const encryptSecret = (secret: string): string => sealWith(keys, secret);

export const decryptSecret = (stored: string): string | null => openWith(keys, stored);

/** True when a stored two-factor secret was written in the old form and should be re-encrypted. */
export const secretNeedsReseal = (stored: string | null | undefined): boolean => needsReseal(stored);

const hashRecoveryCode = (code: string): string =>
  crypto.createHash('sha256').update(code.replace(/[\s-]/g, '').toLowerCase()).digest('hex');

/** Generate N recovery codes; returns the plaintext (show once) and their hashes (store). */
export const generateRecoveryCodes = (n = 8): { plain: string[]; hashes: string[] } => {
  const plain: string[] = [];
  for (let i = 0; i < n; i++) {
    const raw = crypto.randomBytes(5).toString('hex'); // 10 hex chars
    plain.push(`${raw.slice(0, 5)}-${raw.slice(5)}`);
  }
  return { plain, hashes: plain.map(hashRecoveryCode) };
};

/** Return the remaining hashes if the code matched one (consumed), else null. */
export const consumeRecoveryCode = (code: string, hashes: string[]): string[] | null => {
  const h = hashRecoveryCode(code);
  if (!hashes.includes(h)) return null;
  return hashes.filter(x => x !== h);
};
