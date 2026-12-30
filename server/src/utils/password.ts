import bcrypt from 'bcryptjs';
import crypto from 'crypto';
import { promisify } from 'util';

/**
 * Password hashing and verification.
 *
 * New passwords are hashed with PBKDF2-HMAC-SHA-256 through node:crypto, so the
 * work is done by the platform's cryptographic module (an approved algorithm when
 * that module runs in FIPS mode). Stored form:
 *
 *   pbkdf2-sha256$<iterations>$<salt base64>$<derived key base64>
 *
 * Two older forms are still verified so nobody is locked out, and both report
 * needsUpgrade so the caller re-hashes to PBKDF2 at the next successful login:
 *   - bcrypt ($2a$/$2b$/$2y$), computed by bcryptjs in JavaScript. Not an approved
 *     algorithm; accepted only until LEGACY_PASSWORD_HASH_UNTIL (see below).
 *   - a single round of sha256(password + salt) in `password_hash` with the salt in
 *     `salt` (the original test accounts).
 */

const pbkdf2 = promisify(crypto.pbkdf2);

const PBKDF2_PREFIX = 'pbkdf2-sha256';
export const PBKDF2_ITERATIONS = 600_000;
const SALT_BYTES = 16; // 128 bits, the SP 800-132 minimum
const KEY_BYTES = 32;
// Bounds for hashes we agree to verify. The lower bound stops a tampered row from
// downgrading the work factor; the upper bound stops one from stalling a login.
const MIN_ITERATIONS = 100_000;
const MAX_ITERATIONS = 10_000_000;

export const hashPassword = async (plain: string): Promise<string> => {
  const salt = crypto.randomBytes(SALT_BYTES);
  const key = await pbkdf2(plain, salt, PBKDF2_ITERATIONS, KEY_BYTES, 'sha256');
  return `${PBKDF2_PREFIX}$${PBKDF2_ITERATIONS}$${salt.toString('base64')}$${key.toString('base64')}`;
};

const legacySha256 = (plain: string, salt: string): string =>
  crypto.createHash('sha256').update(plain + salt).digest('hex');

const timingSafeEqualStr = (a: string, b: string): boolean => {
  const ba = Buffer.from(a);
  const bb = Buffer.from(b);
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
};

/**
 * bcrypt hashes stop being accepted after LEGACY_PASSWORD_HASH_UNTIL (an ISO date,
 * e.g. 2027-04-15). Unset means "still accepted": the date is set when this change
 * is deployed, to 90 days later. After it, an account that never logged in during
 * the window must use the password-reset flow.
 */
export const legacyHashAccepted = (now: Date = new Date()): boolean => {
  const raw = (process.env.LEGACY_PASSWORD_HASH_UNTIL || '').trim();
  if (!raw) return true;
  const until = new Date(raw);
  if (Number.isNaN(until.getTime())) return true; // a bad value must not lock everyone out
  return now.getTime() <= until.getTime();
};

export interface VerifyResult {
  ok: boolean;
  needsUpgrade: boolean;
  /** True when the password was not checked because its old-format hash is past the cut-off. */
  legacyExpired?: boolean;
}

const verifyPbkdf2 = async (plain: string, stored: string): Promise<boolean> => {
  const parts = stored.split('$');
  if (parts.length !== 4) return false;
  const iterations = Number(parts[1]);
  if (!Number.isInteger(iterations) || iterations < MIN_ITERATIONS || iterations > MAX_ITERATIONS) return false;
  const salt = Buffer.from(parts[2], 'base64');
  const want = Buffer.from(parts[3], 'base64');
  if (salt.length < SALT_BYTES || want.length < 16) return false;
  const got = await pbkdf2(plain, salt, iterations, want.length, 'sha256');
  return crypto.timingSafeEqual(got, want);
};

/**
 * Verify a plaintext password against a stored hash.
 * @param plain      the submitted password
 * @param storedHash value of password_hash (PBKDF2 string, bcrypt string, or legacy sha256 hex)
 * @param storedSalt value of salt (only used for legacy sha256)
 */
export const verifyPassword = async (
  plain: string,
  storedHash: string | null | undefined,
  storedSalt: string | null | undefined
): Promise<VerifyResult> => {
  if (!plain || !storedHash) return { ok: false, needsUpgrade: false };

  if (storedHash.startsWith(`${PBKDF2_PREFIX}$`)) {
    const ok = await verifyPbkdf2(plain, storedHash);
    const iterations = Number(storedHash.split('$')[1]);
    return { ok, needsUpgrade: ok && iterations < PBKDF2_ITERATIONS };
  }

  // bcrypt hashes start with $2a$/$2b$/$2y$
  if (storedHash.startsWith('$2')) {
    if (!legacyHashAccepted()) return { ok: false, needsUpgrade: false, legacyExpired: true };
    const ok = await bcrypt.compare(plain, storedHash);
    return { ok, needsUpgrade: ok };
  }

  // Legacy sha256(password + salt)
  if (storedSalt) {
    if (!legacyHashAccepted()) return { ok: false, needsUpgrade: false, legacyExpired: true };
    const ok = timingSafeEqualStr(legacySha256(plain, storedSalt), storedHash);
    return { ok, needsUpgrade: ok };
  }

  return { ok: false, needsUpgrade: false };
};
