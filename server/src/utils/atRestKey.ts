import crypto from 'crypto';

/**
 * Keys for secrets encrypted at rest (two-factor secrets, connector credentials).
 *
 * v1 records were sealed with a key made by hashing the configured secret once with
 * SHA-256. v2 records use HKDF-SHA-256 (SP 800-56C), with a purpose label so the
 * two-factor key and the connector key differ even when they come from the same
 * configured secret. v1 stays readable; everything new is written as v2.
 */

const DEV_FALLBACK = 'dev-insecure-at-rest-key';

/**
 * The configured secret for a purpose: the first of `envNames` that is set. In
 * production a missing secret is an error; a hard-coded key must never protect
 * real data. Outside production the old per-purpose dev fallback is kept so
 * existing development databases still open.
 */
const configuredSecret = (envNames: string[], devFallback: string): string => {
  for (const n of envNames) {
    const v = process.env[n];
    if (v) return v;
  }
  if (process.env.NODE_ENV === 'production') {
    throw new Error(`No encryption secret configured (set one of: ${envNames.join(', ')}).`);
  }
  return devFallback || DEV_FALLBACK;
};

export interface AtRestKeys {
  /** Key for new records. */
  v2: () => Buffer;
  /** Key the v1 records were sealed with. */
  v1: () => Buffer;
}

export const atRestKeys = (purpose: string, envNames: string[], devFallback: string): AtRestKeys => ({
  v2: () => Buffer.from(crypto.hkdfSync(
    'sha256',
    Buffer.from(configuredSecret(envNames, devFallback), 'utf8'),
    Buffer.alloc(0),
    Buffer.from(`quarkshield/at-rest/${purpose}/v2`, 'utf8'),
    32,
  )),
  v1: () => crypto.createHash('sha256').update(configuredSecret(envNames, devFallback)).digest(),
});

/** AES-256-GCM seal. Output: v2:<iv>:<tag>:<ciphertext>, all base64. */
export const sealWith = (keys: AtRestKeys, plain: string): string => {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', keys.v2(), iv);
  const enc = Buffer.concat([c.update(plain, 'utf8'), c.final()]);
  return `v2:${iv.toString('base64')}:${c.getAuthTag().toString('base64')}:${enc.toString('base64')}`;
};

/** Opens a v2 or v1 record. Returns null for anything else or on any failure. */
export const openWith = (keys: AtRestKeys, stored: string | null | undefined): string | null => {
  try {
    if (!stored) return null;
    const isV2 = stored.startsWith('v2:');
    if (!isV2 && !stored.startsWith('v1:')) return null;
    const [, iv, tag, data] = stored.split(':');
    const d = crypto.createDecipheriv('aes-256-gcm', isV2 ? keys.v2() : keys.v1(), Buffer.from(iv, 'base64'));
    d.setAuthTag(Buffer.from(tag, 'base64'));
    return Buffer.concat([d.update(Buffer.from(data, 'base64')), d.final()]).toString('utf8');
  } catch {
    return null;
  }
};

export const isSealedValue = (v: string | null | undefined): boolean =>
  !!v && (v.startsWith('v1:') || v.startsWith('v2:'));

/** True for a record that opens but was written in the old v1 form. */
export const needsReseal = (v: string | null | undefined): boolean => !!v && v.startsWith('v1:');
