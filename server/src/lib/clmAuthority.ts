/**
 * Authority rules for certificate lifecycle management (CLM): the signed-object
 * format, what a grant may say, and how a job is checked against its grant.
 *
 * The same rules are implemented in Go for the approver tool, the runner and the
 * helper (agent/clm). Both sides are tested against agent/clm/testdata/vectors.json,
 * so a signed object that one side accepts is accepted by the other, and nothing else
 * is. Keep the two in step: change both, then regenerate the vectors.
 *
 * The server checks signatures so it can refuse bad uploads early and show clear
 * errors. It is NOT the trust root. Helpers and runners pin the approver's public key
 * at enrollment and repeat every check themselves, so a compromised console cannot
 * authorize anything.
 */
import crypto from 'crypto';

export const MAX_BODY_BYTES = 64 * 1024;
const MAX_DEPTH = 12;

export const SIGNED_TYPE = 'quarkshield.clm.signed';
export const SIGNED_ALG = 'Ed25519';
const SIGNED_CONTEXT = 'QuarkShield CLM signed object v1\n';

export const GRANT_TYPE = 'quarkshield.clm.grant';
export const ENROLLMENT_TYPE = 'quarkshield.clm.enrollment';
export const APPROVER_KEY_TYPE = 'quarkshield.clm.approver_key';
export const REVOCATION_TYPE = 'quarkshield.clm.revocation';
export const EMERGENCY_TYPE = 'quarkshield.clm.emergency_rotation';

export const MAX_GRANT_LIFETIME_MS = 400 * 24 * 3600 * 1000;

/** A refusal with a message that is safe to show the person who uploaded the object. */
export class ClmError extends Error {}
const refuse = (msg: string): never => { throw new ClmError(msg); };

// ---- Canonical JSON --------------------------------------------------------------------

// Non-negative decimals, at most nine integer and six fraction digits, no exponent and
// no trailing zeros. Every such value has one spelling, the one JavaScript prints.
const NUMBER_RE = /^(0|[1-9][0-9]{0,8})(\.[0-9]{0,5}[1-9])?$/;

const canonicalString = (s: string): string => {
  let out = '"';
  for (let i = 0; i < s.length; i++) {
    const u = s.charCodeAt(i);
    if (u >= 0xd800 && u <= 0xdbff) {
      const next = s.charCodeAt(i + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) refuse('text is not valid UTF-8');
      out += `\\u${u.toString(16)}\\u${next.toString(16)}`;
      i++;
    } else if (u >= 0xdc00 && u <= 0xdfff) {
      refuse('text is not valid UTF-8');
    } else if (u === 0x22 || u === 0x5c) {
      out += '\\' + s[i];
    } else if (u >= 0x20 && u <= 0x7e) {
      out += s[i];
    } else {
      out += '\\u' + u.toString(16).padStart(4, '0');
    }
  }
  return out + '"';
};

/** The one accepted byte form of a JSON value: sorted keys, no whitespace, ASCII only. */
export const canonical = (v: unknown, depth = 0): string => {
  if (depth > MAX_DEPTH) refuse('nested too deeply');
  if (v === null) return 'null';
  if (typeof v === 'boolean') return v ? 'true' : 'false';
  if (typeof v === 'number') {
    const text = Number.isFinite(v) && !Object.is(v, -0) ? String(v) : '';
    if (!NUMBER_RE.test(text)) refuse(`number ${JSON.stringify(String(v))} is not in the accepted form`);
    return text;
  }
  if (typeof v === 'string') return canonicalString(v);
  if (Array.isArray(v)) return '[' + v.map(e => canonical(e, depth + 1)).join(',') + ']';
  if (typeof v === 'object') {
    const o = v as Record<string, unknown>;
    return '{' + Object.keys(o).sort().map(k => canonicalString(k) + ':' + canonical(o[k], depth + 1)).join(',') + '}';
  }
  return refuse(`unsupported value of type ${typeof v}`);
};

const decodeStrict = (text: string): unknown => {
  if (Buffer.byteLength(text) > MAX_BODY_BYTES) refuse('too large');
  try { return JSON.parse(text); } catch { return refuse('not valid JSON'); }
};

/**
 * Parses a signed body and refuses it unless it is already in canonical form. This
 * rules out duplicate keys, alternative spellings and anything two parsers could read
 * differently.
 */
export const parseCanonical = (body: Buffer): Record<string, unknown> => {
  const text = body.toString('latin1'); // canonical bodies are ASCII; anything else fails the comparison
  const v = decodeStrict(text);
  if (v === null || typeof v !== 'object' || Array.isArray(v)) refuse('body is not a JSON object');
  if (canonical(v) !== text) refuse('body is not in canonical form');
  return v as Record<string, unknown>;
};

// ---- Field readers ---------------------------------------------------------------------

type Obj = Record<string, unknown>;
interface Fields { where: string; m: Obj }

const own = (o: Obj, k: string) => Object.prototype.hasOwnProperty.call(o, k);

const objectAt = (where: string, v: unknown, keys: string[]): Fields => {
  if (v === null || typeof v !== 'object' || Array.isArray(v)) refuse(`${where} must be an object`);
  const m = v as Obj;
  for (const k of keys) if (!own(m, k)) refuse(`${where} is missing ${JSON.stringify(k)}`);
  for (const k of Object.keys(m)) if (!keys.includes(k)) refuse(`${where} has an unknown field ${JSON.stringify(k)}`);
  return { where, m };
};

const path = (f: Fields, k: string) => `${f.where}.${k}`;

const str = (f: Fields, k: string, re?: RegExp): string => {
  const s = f.m[k];
  if (typeof s !== 'string') return refuse(`${path(f, k)} must be text`);
  if (re && !re.test(s)) refuse(`${path(f, k)} has a value that is not allowed`);
  return s;
};

const oneOf = <T extends string>(f: Fields, k: string, allowed: readonly T[]): T => {
  const s = f.m[k];
  if (typeof s !== 'string' || !allowed.includes(s as T)) return refuse(`${path(f, k)} must be one of: ${allowed.join(', ')}`);
  return s as T;
};

const bool = (f: Fields, k: string): boolean => {
  const b = f.m[k];
  if (typeof b !== 'boolean') return refuse(`${path(f, k)} must be true or false`);
  return b;
};

const integer = (f: Fields, k: string, min: number, max: number): number => {
  const n = f.m[k];
  if (typeof n !== 'number' || !Number.isInteger(n) || n < min || n > max) {
    return refuse(`${path(f, k)} must be a whole number from ${min} to ${max}`);
  }
  return n;
};

const list = (f: Fields, k: string, min: number, max: number): unknown[] => {
  const a = f.m[k];
  if (!Array.isArray(a) || a.length < min || a.length > max) return refuse(`${path(f, k)} must be a list of ${min} to ${max} items`);
  return a;
};

// JavaScript's `$` also matches before a final line break only with the m flag, which
// none of these use, so `$` here means the very end, as it does in Go.
const HEX64_RE = /^[0-9a-f]{64}$/;
const ID_RE = /^[a-z0-9][a-z0-9_.-]{0,63}$/;
const TENANT_RE = /^[a-z0-9][a-z0-9_.-]{0,99}$/;
// The last label must start with a letter, which keeps IP addresses out.
const DNS_NAME_RE = /^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$/;
const URL_RE = /^https:\/\/[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?(:[0-9]{1,5})?(\/[A-Za-z0-9._~/-]{0,512})?$/;
const ADDRESS_RE = /^([a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?|\[::1\]):([0-9]{1,5})$/;
const TIME_RE = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/;
const CLOCK_RE = /^([01][0-9]|2[0-3]):[0-5][0-9]$/;
const FRAC_RE = /^0\.[0-9]{1,6}$/;
const HOST_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$/;
const LABEL_RE = /^[A-Za-z0-9][A-Za-z0-9 ._@-]{0,63}$/;

const TARGET_ACTIONS = ['nginx.reload', 'apache.reload', 'none'] as const;
const WEEKDAYS = ['MON', 'TUE', 'WED', 'THU', 'FRI', 'SAT', 'SUN'];

const time = (f: Fields, k: string): Date => {
  const s = f.m[k];
  if (typeof s !== 'string' || !TIME_RE.test(s)) return refuse(`${path(f, k)} must be a UTC time such as 2027-12-16T00:00:00Z`);
  const d = new Date(s);
  if (Number.isNaN(d.getTime()) || d.toISOString().slice(0, 19) + 'Z' !== s) refuse(`${path(f, k)} is not a real date`);
  return d;
};

const validPort = (s: string): boolean => { const n = Number(s); return n >= 1 && n <= 65535 && String(n) === s; };

/** Whether a granted name (exact, or a one-label wildcard) covers a host name. */
export const nameCovers = (granted: string, host: string): boolean => {
  if (granted === host) return true;
  if (granted.startsWith('*.')) {
    const dot = host.indexOf('.');
    return dot > 0 && host.slice(dot) === granted.slice(1);
  }
  return false;
};

// ---- Signed envelope -------------------------------------------------------------------

export interface Signed { type: string; alg: string; key_id: string; body: string; signature: string }

const sha256Hex = (data: Buffer | string): string => crypto.createHash('sha256').update(data).digest('hex');

const strictBase64 = (s: string): Buffer | null => {
  const b = Buffer.from(s, 'base64');
  return b.toString('base64') === s ? b : null;
};

/** Reads a base64 Ed25519 public key. Returns the raw 32 bytes. */
export const parsePublicKey = (s: unknown): Buffer => {
  const raw = typeof s === 'string' ? strictBase64(s) : null;
  if (!raw || raw.length !== 32) return refuse('not a base64 Ed25519 public key');
  return raw;
};

/** Hex SHA-256 of the raw public key. */
export const keyId = (rawPublicKey: Buffer): string => sha256Hex(rawPublicKey);

const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const toKeyObject = (raw: Buffer) => crypto.createPublicKey({ key: Buffer.concat([ED25519_SPKI_PREFIX, raw]), format: 'der', type: 'spki' });

/** Reads an envelope. Checks the shape only. */
export const parseSigned = (input: unknown): Signed => {
  const v = typeof input === 'string' ? decodeStrict(input) : input;
  const f = objectAt('signed object', v, ['type', 'alg', 'key_id', 'body', 'signature']);
  return {
    type: oneOf(f, 'type', [SIGNED_TYPE]),
    alg: oneOf(f, 'alg', [SIGNED_ALG]),
    key_id: str(f, 'key_id', HEX64_RE),
    body: str(f, 'body'),
    signature: str(f, 'signature'),
  };
};

/** Checks the signature against a raw public key and returns the signed bytes. */
export const verifySigned = (s: Signed, rawPublicKey: Buffer): Buffer => {
  if (s.type !== SIGNED_TYPE || s.alg !== SIGNED_ALG) refuse('not a QuarkShield CLM signed object');
  if (rawPublicKey.length !== 32) refuse('invalid public key');
  if (s.key_id !== keyId(rawPublicKey)) refuse(`signed by a different key (${s.key_id.slice(0, 12)})`);
  const body = strictBase64(s.body);
  if (!body || body.length === 0 || body.length > MAX_BODY_BYTES) return refuse('body is not valid base64');
  const sig = strictBase64(s.signature);
  if (!sig || sig.length !== 64) return refuse('signature is not valid base64');
  let ok = false;
  try { ok = crypto.verify(null, Buffer.concat([Buffer.from(SIGNED_CONTEXT), body]), toKeyObject(rawPublicKey), sig); } catch { ok = false; }
  if (!ok) refuse('signature does not match');
  return body;
};

// ---- Grant -----------------------------------------------------------------------------

/** The two kinds of grant. A certificate grant lets CLM renew one certificate. A key
 *  exchange grant lets the helper set the TLS key exchange groups of one listener. Each
 *  kind has its own fields, so one can never be read as the other. */
export const GRANT_KINDS = ['certificate', 'key_exchange'] as const;
export type GrantKind = typeof GRANT_KINDS[number];
export const KEX_PROFILES = ['kex-cnsa2', 'kex-hybrid-default'] as const;
export const KEX_CLASSICAL = ['allowed', 'refused'] as const;
// The helper writes a directive only for web servers it can check afterwards.
const KEX_ACTIONS = ['nginx.reload'] as const;

/** The groups a key exchange grant asks for, in order, as the web server takes them. */
export const kexGroupList = (k: { profile: typeof KEX_PROFILES[number]; classicalClients: typeof KEX_CLASSICAL[number] }): string => {
  const [hybrid, classical] = k.profile === 'kex-cnsa2'
    ? ['SecP384r1MLKEM1024', ['secp384r1']] as const
    : ['X25519MLKEM768', ['X25519', 'prime256v1']] as const;
  return [hybrid, ...(k.classicalClients === 'allowed' ? classical : [])].join(':');
};

export interface Grant {
  kind: GrantKind;
  /** Set for a key exchange grant only. Such a grant names no runner and no CA, and
   *  renewal.maxOrdersPerSevenDays holds its max_changes_per_7_days. */
  kex?: { profile: typeof KEX_PROFILES[number]; classicalClients: typeof KEX_CLASSICAL[number] };
  version: number;
  grantId: string;
  tenant: string;
  bindingId: string;
  deviceKeySha256: string;
  runnerKeySha256: string[];
  names: string[];
  ca: { connector: string; directoryUrl: string; backupConnector: string | null };
  cryptoProfile: string;
  newKeyEachRenewal: boolean;
  target: { action: typeof TARGET_ACTIONS[number]; verifyAddress: string; verifySni: string };
  renewal: { useAri: boolean; fallbackFraction: number; maxOrdersPerSevenDays: number };
  windows: { days: string[]; startUtc: string; endUtc: string }[];
  expiresAt: Date;
  /** Identifies the exact signed bytes this grant was read from. */
  bodySha256: string;
}

const hexList = (f: Fields, k: string, min: number, max: number): string[] => {
  const raw = list(f, k, min, max);
  const seen = new Set<string>();
  for (const e of raw) {
    if (typeof e !== 'string' || !HEX64_RE.test(e) || seen.has(e)) refuse(`${path(f, k)} must hold distinct SHA-256 key thumbprints`);
    seen.add(e as string);
  }
  return raw as string[];
};

const grantNames = (f: Fields): string[] => {
  const names = list(f, 'names', 1, 100);
  const seen = new Set<string>();
  for (const e of names) {
    if (typeof e !== 'string' || e.length > 253 || !DNS_NAME_RE.test(e) || seen.has(e)) refuse('grant.names must hold distinct lowercase DNS names');
    seen.add(e as string);
  }
  return names as string[];
};

const grantTarget = <A extends string>(f: Fields, names: string[], actions: readonly A[]) => {
  const targetF = objectAt('grant.target', f.m.target, ['action', 'verify']);
  const action = oneOf(targetF, 'action', actions);
  const verifyF = objectAt('grant.target.verify', targetF.m.verify, ['address', 'sni']);
  const verifyAddress = str(verifyF, 'address', ADDRESS_RE);
  if (!validPort(ADDRESS_RE.exec(verifyAddress)![3])) refuse('grant.target.verify.address has a value that is not allowed');
  const verifySni = str(verifyF, 'sni', DNS_NAME_RE);
  if (verifySni.startsWith('*.') || !names.some(n => nameCovers(n, verifySni))) {
    refuse('grant.target.verify.sni must be a host name covered by grant.names');
  }
  return { action, verifyAddress, verifySni };
};

const grantWindows = (f: Fields) => list(f, 'maintenance_windows', 0, 14).map((w, i) => {
  const wf = objectAt(`grant.maintenance_windows[${i}]`, w, ['days', 'start_utc', 'end_utc']);
  const days = list(wf, 'days', 1, 7);
  const daySeen = new Set<string>();
  for (const d of days) {
    if (typeof d !== 'string' || !WEEKDAYS.includes(d) || daySeen.has(d)) refuse(`${path(wf, 'days')} must hold distinct days from MON to SUN`);
    daySeen.add(d as string);
  }
  const startUtc = str(wf, 'start_utc', CLOCK_RE);
  const endUtc = str(wf, 'end_utc', CLOCK_RE);
  if (startUtc === endUtc) refuse(`${path(wf, 'end_utc')} must differ from the start`);
  return { days: days as string[], startUtc, endUtc };
});

/** Reads a key exchange grant. It has no certificate authority, no runner and no
 *  renewal rule: the helper alone changes one setting of one listener. */
const parseKexGrant = (obj: unknown, body: Buffer): Grant => {
  const f = objectAt('grant', obj, ['type', 'kind', 'version', 'grant_id', 'tenant', 'binding_id',
    'device_key_sha256', 'names', 'key_exchange', 'target', 'max_changes_per_7_days', 'maintenance_windows', 'expires_at']);
  oneOf(f, 'type', [GRANT_TYPE]);
  const version = integer(f, 'version', 1, 999999999);
  const grantId = str(f, 'grant_id', ID_RE);
  const tenant = str(f, 'tenant', TENANT_RE);
  const bindingId = str(f, 'binding_id', ID_RE);
  const deviceKeySha256 = str(f, 'device_key_sha256', HEX64_RE);
  // The setting applies to a whole listener, so the grant names every host name on it.
  const names = grantNames(f);
  const kx = objectAt('grant.key_exchange', f.m.key_exchange, ['profile', 'classical_clients']);
  const profile = oneOf(kx, 'profile', KEX_PROFILES);
  const classicalClients = oneOf(kx, 'classical_clients', KEX_CLASSICAL);
  const target = grantTarget(f, names, KEX_ACTIONS);
  const maxChanges = integer(f, 'max_changes_per_7_days', 1, 20);
  const windows = grantWindows(f);
  const expiresAt = time(f, 'expires_at');
  return {
    kind: 'key_exchange', kex: { profile, classicalClients }, version, grantId, tenant, bindingId, deviceKeySha256,
    runnerKeySha256: [], names, ca: { connector: '', directoryUrl: '', backupConnector: null },
    cryptoProfile: profile, newKeyEachRenewal: false, target,
    renewal: { useAri: false, fallbackFraction: 0, maxOrdersPerSevenDays: maxChanges },
    windows, expiresAt, bodySha256: sha256Hex(body),
  };
};

/** Validates a grant body. The body must already be verified as signed. */
export const parseGrant = (body: Buffer): Grant => {
  const obj = parseCanonical(body);
  // The kind decides which fields the grant must have, so it is read first.
  if (obj !== null && typeof obj === 'object' && !Array.isArray(obj) && (obj as Record<string, unknown>).kind === 'key_exchange') {
    return parseKexGrant(obj, body);
  }
  const f = objectAt('grant', obj, ['type', 'kind', 'version', 'grant_id', 'tenant', 'binding_id',
    'device_key_sha256', 'runner_key_sha256', 'names', 'ca', 'crypto_profile', 'new_key_each_renewal',
    'target', 'renewal', 'maintenance_windows', 'expires_at']);
  oneOf(f, 'type', [GRANT_TYPE]);
  oneOf(f, 'kind', GRANT_KINDS);
  const version = integer(f, 'version', 1, 999999999);
  const grantId = str(f, 'grant_id', ID_RE);
  const tenant = str(f, 'tenant', TENANT_RE);
  const bindingId = str(f, 'binding_id', ID_RE);
  const deviceKeySha256 = str(f, 'device_key_sha256', HEX64_RE);
  const runnerKeySha256 = hexList(f, 'runner_key_sha256', 1, 8);

  const names = grantNames(f);

  const caF = objectAt('grant.ca', f.m.ca, ['connector', 'directory_url', 'backup_connector']);
  const connector = str(caF, 'connector', ID_RE);
  const directoryUrl = str(caF, 'directory_url', URL_RE);
  const urlPort = URL_RE.exec(directoryUrl)![2];
  if (urlPort && !validPort(urlPort.slice(1))) refuse('grant.ca.directory_url has a value that is not allowed');
  let backupConnector: string | null = null;
  if (caF.m.backup_connector !== null) {
    backupConnector = str(caF, 'backup_connector', ID_RE);
    if (backupConnector === connector) refuse('grant.ca.backup_connector must differ from the connector');
  }

  const cryptoProfile = str(f, 'crypto_profile', ID_RE);
  const newKeyEachRenewal = bool(f, 'new_key_each_renewal');

  const target = grantTarget(f, names, TARGET_ACTIONS);

  const renewalF = objectAt('grant.renewal', f.m.renewal, ['use_ari', 'fallback_lifetime_fraction_remaining', 'max_orders_per_7_days']);
  const useAri = bool(renewalF, 'use_ari');
  const frac = renewalF.m.fallback_lifetime_fraction_remaining;
  // Compared as text, exactly as the Go side does, so both sides agree at the edges.
  if (typeof frac !== 'number' || !FRAC_RE.test(String(frac)) || String(frac) < '0.1' || String(frac) > '0.9') {
    refuse('grant.renewal.fallback_lifetime_fraction_remaining must be from 0.1 to 0.9');
  }
  const maxOrdersPerSevenDays = integer(renewalF, 'max_orders_per_7_days', 1, 20);

  const windows = grantWindows(f);

  const expiresAt = time(f, 'expires_at');
  return {
    kind: 'certificate', version, grantId, tenant, bindingId, deviceKeySha256, runnerKeySha256, names,
    ca: { connector, directoryUrl, backupConnector }, cryptoProfile, newKeyEachRenewal, target,
    renewal: { useAri, fallbackFraction: frac as number, maxOrdersPerSevenDays },
    windows, expiresAt, bodySha256: sha256Hex(body),
  };
};

/** Checks the signature with the approver key, then the grant rules. */
export const verifyGrant = (s: Signed, approverKey: Buffer): Grant => parseGrant(verifySigned(s, approverKey));

/** Refuses a grant that has expired or runs for more than 400 days. */
export const checkGrantTime = (g: Grant, now: Date): void => {
  if (g.expiresAt.getTime() <= now.getTime()) refuse('the grant has expired');
  if (g.expiresAt.getTime() - now.getTime() > MAX_GRANT_LIFETIME_MS) refuse('the grant runs for more than 400 days');
};

/** Whether the grant names this device, in this role, for this tenant. */
export const checkGrantDevice = (g: Grant, tenant: string, role: string, keySha256: string): void => {
  if (g.tenant !== tenant) refuse('the grant is for a different tenant');
  if (role === 'helper' && g.deviceKeySha256 === keySha256) return;
  if (role === 'runner' && g.runnerKeySha256.includes(keySha256)) return;
  refuse('the grant does not name this device');
};

/** kind is that of the grant on record; absent means a certificate grant. */
export interface GrantRecord { version: number; bodySha256: string; kind?: GrantKind }

/**
 * Refuses a replayed grant. A newer version replaces the one on record. The same
 * version is accepted only when it is the same signed bytes.
 */
export const checkGrantSuccession = (g: Grant, last: GrantRecord | null): void => {
  if (!last) return;
  // A binding is for a certificate or for a key exchange, for good.
  const lastKind = last.kind || 'certificate';
  if (g.kind !== lastKind) refuse(`the binding has a ${lastKind} grant on record, and a ${g.kind} grant was presented for it; use a binding of its own`);
  if (g.version > last.version) return;
  if (g.version === last.version && g.bodySha256 === last.bodySha256) return;
  if (g.version === last.version) refuse('a different grant already uses this version number');
  refuse(`an older grant (version ${g.version}) was presented after version ${last.version}`);
};

// ---- Enrollment and approver key -------------------------------------------------------

export interface Enrollment {
  tenant: string; role: 'helper' | 'runner'; host: string; devicePublicKey: string; deviceKeySha256: string;
  keyProtection: 'software' | 'tpm' | 'pkcs11'; issuedAt: Date; bodySha256: string;
}

/** Validates an enrollment body. The body must already be verified as signed. */
export const parseEnrollment = (body: Buffer): Enrollment => {
  const f = objectAt('enrollment', parseCanonical(body),
    ['type', 'tenant', 'role', 'host', 'device_public_key', 'device_key_sha256', 'key_protection', 'issued_at']);
  oneOf(f, 'type', [ENROLLMENT_TYPE]);
  const tenant = str(f, 'tenant', TENANT_RE);
  const role = oneOf(f, 'role', ['helper', 'runner'] as const);
  const host = str(f, 'host', HOST_RE);
  const devicePublicKey = str(f, 'device_public_key');
  let raw: Buffer;
  try { raw = parsePublicKey(devicePublicKey); } catch { return refuse('enrollment.device_public_key is not a base64 Ed25519 public key'); }
  const deviceKeySha256 = str(f, 'device_key_sha256', HEX64_RE);
  if (deviceKeySha256 !== keyId(raw)) refuse('enrollment.device_key_sha256 does not match the device public key');
  const keyProtection = oneOf(f, 'key_protection', ['software', 'tpm', 'pkcs11'] as const);
  const issuedAt = time(f, 'issued_at');
  return { tenant, role, host, devicePublicKey, deviceKeySha256, keyProtection, issuedAt, bodySha256: sha256Hex(body) };
};

export const verifyEnrollment = (s: Signed, approverKey: Buffer): Enrollment => parseEnrollment(verifySigned(s, approverKey));

export interface ApproverKeyStatement { tenant: string; publicKey: string; label: string; createdAt: Date; keyId: string }

/**
 * Reads the approver's statement of its own public key for one tenant. It is signed
 * with that same key, which proves whoever registers it holds the private key.
 */
export const verifyApproverKey = (s: Signed): ApproverKeyStatement => {
  const rawBody = strictBase64(s.body);
  if (!rawBody || rawBody.length === 0 || rawBody.length > MAX_BODY_BYTES) return refuse('body is not valid base64');
  const f = objectAt('approver key', parseCanonical(rawBody), ['type', 'tenant', 'public_key', 'label', 'created_at']);
  oneOf(f, 'type', [APPROVER_KEY_TYPE]);
  const tenant = str(f, 'tenant', TENANT_RE);
  const publicKey = str(f, 'public_key');
  const label = str(f, 'label', LABEL_RE);
  const createdAt = time(f, 'created_at');
  let raw: Buffer;
  try { raw = parsePublicKey(publicKey); } catch { return refuse('approver key.public_key is not a base64 Ed25519 public key'); }
  verifySigned(s, raw);
  return { tenant, publicKey, label, createdAt, keyId: keyId(raw) };
};

// ---- Revocation order ------------------------------------------------------------------

export const MAX_REVOCATION_LIFETIME_MS = 30 * 24 * 3600 * 1000;
/** The reasons an order may give, in the order the Go side lists them. */
export const REVOCATION_REASONS = ['cessation_of_operation', 'key_compromise', 'superseded', 'unspecified'] as const;
const SERIAL_RE = /^[0-9a-f]{1,40}$/;

/**
 * The approver's order to revoke one certificate. A revocation cannot be undone, so it
 * is never part of a grant and the console cannot write one. The server stores the order
 * and passes it to a runner, which checks it against the approver key it pinned.
 */
export interface Revocation {
  orderId: string; tenant: string; bindingId: string; fingerprintSha256: string; serial: string;
  reason: typeof REVOCATION_REASONS[number]; ca: { connector: string; directoryUrl: string };
  /** Must be true to revoke the certificate the service presents today. */
  revokeInUse: boolean; issuedAt: Date; expiresAt: Date; bodySha256: string;
}

export const parseRevocation = (body: Buffer): Revocation => {
  const f = objectAt('revocation', parseCanonical(body),
    ['type', 'order_id', 'tenant', 'binding_id', 'fingerprint_sha256', 'serial', 'reason', 'ca', 'revoke_in_use', 'issued_at', 'expires_at']);
  oneOf(f, 'type', [REVOCATION_TYPE]);
  const orderId = str(f, 'order_id', ID_RE);
  const tenant = str(f, 'tenant', TENANT_RE);
  const bindingId = str(f, 'binding_id', ID_RE);
  const fingerprintSha256 = str(f, 'fingerprint_sha256', HEX64_RE);
  const serial = str(f, 'serial', SERIAL_RE);
  if (serial.length > 1 && serial[0] === '0') refuse('revocation.serial must not start with a zero');
  const reason = oneOf(f, 'reason', REVOCATION_REASONS);
  const ca = objectAt('revocation.ca', f.m.ca, ['connector', 'directory_url']);
  const connector = str(ca, 'connector', ID_RE);
  const directoryUrl = str(ca, 'directory_url', URL_RE);
  const revokeInUse = bool(f, 'revoke_in_use');
  const issuedAt = time(f, 'issued_at');
  const expiresAt = time(f, 'expires_at');
  if (expiresAt.getTime() <= issuedAt.getTime()) refuse('revocation.expires_at must be after issued_at');
  if (expiresAt.getTime() - issuedAt.getTime() > MAX_REVOCATION_LIFETIME_MS) refuse('a revocation order may wait at most 30 days');
  return { orderId, tenant, bindingId, fingerprintSha256, serial, reason, ca: { connector, directoryUrl }, revokeInUse, issuedAt, expiresAt, bodySha256: sha256Hex(body) };
};

export const verifyRevocation = (s: Signed, approverKey: Buffer): Revocation => parseRevocation(verifySigned(s, approverKey));

/** Refuses an order that is dated in the future or has run out. A clock a few minutes off is allowed for. */
export const checkRevocationTime = (r: Revocation, now: Date): void => {
  if (r.issuedAt.getTime() > now.getTime() + 5 * 60 * 1000) refuse('the revocation order is dated in the future');
  if (r.expiresAt.getTime() <= now.getTime()) refuse('the revocation order has expired');
};

// ---- Emergency rotation order ----------------------------------------------------------

export const MAX_EMERGENCY_LIFETIME_MS = 7 * 24 * 3600 * 1000;
export const MAX_EMERGENCY_BINDINGS = 50;
export const EMERGENCY_REASONS = ['ca_incident', 'key_compromise'] as const;

/**
 * The approver's order to replace the certificates of some bindings now. It lets a job
 * skip the maintenance windows and the weekly order limit of the binding's grant, and
 * nothing else: each job still runs under that grant. The order names each binding with
 * the grant it was signed against. The console cannot write one; devices check it
 * against the approver key they pinned.
 */
export interface Emergency {
  orderId: string; tenant: string; reason: typeof EMERGENCY_REASONS[number];
  /** Order from the backup connector each grant names. Every grant must name one. */
  useBackupCa: boolean;
  bindings: { bindingId: string; grantId: string; grantVersion: number }[];
  issuedAt: Date; expiresAt: Date; bodySha256: string;
}

export const parseEmergency = (body: Buffer): Emergency => {
  const f = objectAt('emergency', parseCanonical(body), ['type', 'order_id', 'tenant', 'reason', 'use_backup_ca', 'bindings', 'issued_at', 'expires_at']);
  oneOf(f, 'type', [EMERGENCY_TYPE]);
  const orderId = str(f, 'order_id', ID_RE);
  const tenant = str(f, 'tenant', TENANT_RE);
  const reason = oneOf(f, 'reason', EMERGENCY_REASONS);
  const useBackupCa = bool(f, 'use_backup_ca');
  const seen = new Set<string>();
  const bindings = list(f, 'bindings', 1, MAX_EMERGENCY_BINDINGS).map((v, i) => {
    const b = objectAt(`emergency.bindings[${i}]`, v, ['binding_id', 'grant_id', 'grant_version']);
    const one = { bindingId: str(b, 'binding_id', ID_RE), grantId: str(b, 'grant_id', ID_RE), grantVersion: integer(b, 'grant_version', 1, 999999999) };
    if (seen.has(one.bindingId)) refuse('emergency.bindings must name each binding once');
    seen.add(one.bindingId);
    return one;
  });
  const issuedAt = time(f, 'issued_at');
  const expiresAt = time(f, 'expires_at');
  if (expiresAt.getTime() <= issuedAt.getTime()) refuse('emergency.expires_at must be after issued_at');
  if (expiresAt.getTime() - issuedAt.getTime() > MAX_EMERGENCY_LIFETIME_MS) refuse('an emergency order may stay usable at most 7 days');
  return { orderId, tenant, reason, useBackupCa, bindings, issuedAt, expiresAt, bodySha256: sha256Hex(body) };
};

export const verifyEmergency = (s: Signed, approverKey: Buffer): Emergency => parseEmergency(verifySigned(s, approverKey));

/** Refuses an order that is dated in the future or has run out. A clock a few minutes off is allowed for. */
export const checkEmergencyTime = (e: Emergency, now: Date): void => {
  if (e.issuedAt.getTime() > now.getTime() + 5 * 60 * 1000) refuse('the emergency order is dated in the future');
  if (e.expiresAt.getTime() <= now.getTime()) refuse('the emergency order has expired');
};

/**
 * Whether an order covers a job step under a grant. Devices run the same check. The
 * end date stops a job from starting or switching certificates; checking and tidying up
 * after a switch are not held to it.
 */
export const checkEmergencyCovers = (e: Emergency, j: { bindingId: string; step: string }, g: Grant, now: Date): void => {
  if (e.tenant !== g.tenant) refuse(`the emergency order is for tenant "${e.tenant}", and the grant is for "${g.tenant}"`);
  if (g.kind !== 'certificate') refuse('an emergency order replaces certificates, and this grant is a key exchange grant');
  const named = e.bindings.find(b => b.bindingId === j.bindingId);
  if (!named) return refuse('the emergency order does not name this binding');
  if (named.grantId !== g.grantId || named.grantVersion !== g.version) {
    refuse(`the emergency order was signed against grant ${named.grantId} version ${named.grantVersion}, but ${g.grantId} version ${g.version} is on record`);
  }
  if (e.useBackupCa && !g.ca.backupConnector) refuse('the emergency order asks for the backup certificate authority, and the grant names none');
  if (e.issuedAt.getTime() > now.getTime() + 5 * 60 * 1000) refuse('the emergency order is dated in the future');
  if (j.step !== 'VERIFY' && j.step !== 'CLEANUP' && e.expiresAt.getTime() <= now.getTime()) refuse('the emergency order has expired');
};

// ---- Job -------------------------------------------------------------------------------

// A helper that deploys or verifies also rolls back on the host when that fails, so
// rollback is not a step the console can order.
export const JOB_STEPS = ['GENERATE_KEY_AND_CSR', 'ORDER', 'DEPLOY', 'VERIFY', 'CLEANUP'] as const;
export type JobStep = typeof JOB_STEPS[number];

/** Which kind of device carries out a step. The private key never leaves the helper,
 *  and only the runner talks to a certificate authority. */
export const stepRole = (step: JobStep): 'helper' | 'runner' => (step === 'ORDER' ? 'runner' : 'helper');
export const JOB_TRIGGERS = ['expiry', 'ari', 'policy', 'manual', 'emergency'] as const;

export interface Job {
  jobId: string; bindingId: string; grantId: string; grantVersion: number; kind: GrantKind;
  step: typeof JOB_STEPS[number]; trigger: typeof JOB_TRIGGERS[number]; leaseExpiresAt: Date;
}

/** Reads a job and refuses any field it does not know. A job carries no names, paths or commands. */
export const parseJob = (text: string): Job => {
  const f = objectAt('job', decodeStrict(text), ['job_id', 'binding_id', 'grant_id', 'grant_version', 'kind', 'step', 'trigger', 'lease_expires_at']);
  return {
    jobId: str(f, 'job_id', ID_RE),
    bindingId: str(f, 'binding_id', ID_RE),
    grantId: str(f, 'grant_id', ID_RE),
    grantVersion: integer(f, 'grant_version', 1, 999999999),
    kind: oneOf(f, 'kind', GRANT_KINDS),
    step: oneOf(f, 'step', JOB_STEPS),
    trigger: oneOf(f, 'trigger', JOB_TRIGGERS),
    leaseExpiresAt: time(f, 'lease_expires_at'),
  };
};

/**
 * Decides whether a job fits the grant on record for its binding. The server uses it
 * before queuing a job. Devices run the same check themselves.
 */
export const checkJob = (j: Job, g: Grant, now: Date, order: Emergency | null = null): void => {
  if (j.bindingId !== g.bindingId) refuse('the job is for a different binding than the grant');
  if (j.grantId !== g.grantId) refuse('the job names a different grant');
  // A job cannot make a grant mean something else: a certificate job under a key
  // exchange grant, or the other way round, is refused.
  if (j.kind !== g.kind) refuse(`the job is a ${j.kind} job, but the grant on record is a ${g.kind} grant`);
  if (g.kind === 'key_exchange' && (j.step === 'GENERATE_KEY_AND_CSR' || j.step === 'ORDER')) refuse(`a key exchange job has no step ${j.step}`);
  if (j.grantVersion !== g.version) refuse(`the job names grant version ${j.grantVersion}, but version ${g.version} is on record`);
  if (j.trigger === 'emergency') {
    if (!order) return refuse('an emergency job needs an order signed by the approver');
    checkEmergencyCovers(order, j, g, now);
  } else if (order) refuse('an emergency order came with a job that is not an emergency job');
  if (g.expiresAt.getTime() <= now.getTime()) refuse('the grant has expired');
  if (j.leaseExpiresAt.getTime() <= now.getTime()) refuse('the lease on this job has expired');
};
