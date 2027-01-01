/**
 * Certificate revocation orders.
 *
 * An order is signed by the approver for one certificate. The server checks it, stores
 * it and hands it to a runner the binding's grant names. It never decides that a
 * certificate should be revoked, and it cannot change what an order says: the runner
 * checks the same signed bytes against the approver key it pinned at enrollment.
 */
import crypto from 'crypto';
import pool from '../config/db';
import {
  ClmError, Revocation, Signed, SIGNED_ALG, SIGNED_TYPE, checkRevocationTime, parsePublicKey, parseRevocation, parseSigned, verifyRevocation,
} from './clmAuthority';
import { appendClmEvent } from './clmEvents';
import { LEASE_MS, MAX_ATTEMPTS, retryDelayMs } from './clmJobs';
import type { JobDevice } from './clmJobStore';

const refuse = (msg: string): never => { throw new ClmError(msg); };

/** A refusal with the HTTP status the caller should see. */
export class RevocationRefused extends Error {
  constructor(public status: number, message: string) { super(message); }
}

export type RevocationState = 'QUEUED' | 'REQUESTED' | 'FAILED' | 'CANCELLED';

/**
 * Whether the authority has published an accepted revocation.
 * PENDING: a runner is still looking. CONFIRMED: seen in a list signed by the issuer.
 * NOT_PUBLISHED: the certificate names no list. UNCONFIRMED: not seen within the time
 * allowed. EXPIRED: the certificate expired first.
 */
export type ConfirmState = 'PENDING' | 'CONFIRMED' | 'NOT_PUBLISHED' | 'UNCONFIRMED' | 'EXPIRED';

/** How long after the authority accepted a request the list is looked at for the first time. */
export const CONFIRM_FIRST_MS = 15 * 60 * 1000;
/** How long a runner keeps looking before the revocation is marked UNCONFIRMED. */
export const CONFIRM_GIVE_UP_MS = 7 * 24 * 3600 * 1000;
const CONFIRM_MAX_GAP_MS = 12 * 3600 * 1000;

/** The wait before the next look: 15 minutes, doubling, at most 12 hours. `checks` counts the looks already made. */
export const confirmDelayMs = (checks: number): number =>
  Math.min(CONFIRM_MAX_GAP_MS, CONFIRM_FIRST_MS * 2 ** Math.max(0, Math.min(checks, 10)));

const MAX_PEM = 16 * 1024;

/** A serial number as an order writes it: lowercase hex with no leading zeros. */
export const normalSerial = (hex: string): string => hex.toLowerCase().replace(/^0+(?=.)/, '');

export interface CertToRevoke { pem: string; fingerprintSha256: string; serial: string; notAfter: Date }

/**
 * Reads the certificate an order is about and confirms it is the one the order names.
 * Only the first certificate of the text is kept. Pure, so it is tested without a database.
 */
export const readCertToRevoke = (pem: unknown, order: Pick<Revocation, 'fingerprintSha256' | 'serial'>): CertToRevoke => {
  if (typeof pem !== 'string' || !pem || pem.length > MAX_PEM * 4) return refuse('the certificate in PEM form is required');
  const block = pem.match(/-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+?-----END CERTIFICATE-----/);
  if (!block || block[0].length > MAX_PEM) return refuse('the text holds no certificate');
  let cert: crypto.X509Certificate;
  try { cert = new crypto.X509Certificate(block[0]); } catch { return refuse('the certificate cannot be read'); }
  if (cert.ca) refuse('it is a CA certificate; a revocation order is for a service\'s certificate');
  const fingerprintSha256 = crypto.createHash('sha256').update(cert.raw).digest('hex');
  if (fingerprintSha256 !== order.fingerprintSha256) refuse('the certificate is not the one the revocation order names');
  const serial = normalSerial(cert.serialNumber);
  if (serial !== order.serial) refuse('the certificate\'s serial number is not the one the revocation order names');
  return { pem: block[0] + '\n', fingerprintSha256, serial, notAfter: new Date(cert.validTo) };
};

export interface RevocationResult {
  outcome: 'done' | 'retry' | 'failed' | 'refused';
  fingerprintSha256?: string; alreadyRevoked?: boolean; errorCode?: string; message?: string; retryAfterSeconds?: number;
}

export interface ConfirmResult {
  outcome: 'confirmed' | 'not_yet' | 'not_published' | 'unavailable' | 'expired';
  fingerprintSha256?: string; sourceUrl?: string; revokedAt?: Date; listIssuedAt?: Date; message?: string;
}

const readUrl = (v: unknown): string => {
  if (typeof v !== 'string' || v.length > 500 || !/^https?:\/\/[\x21-\x7e]+$/.test(v)) return refuse('source_url must be an http or https address');
  try { new URL(v); } catch { return refuse('source_url must be an http or https address'); }
  return v;
};
const readTime = (name: string, v: unknown): Date => {
  if (typeof v !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(v) || Number.isNaN(Date.parse(v))) return refuse(`${name} must be a time such as 2027-01-31T00:00:00Z`);
  return new Date(v);
};

/** Reads a runner's report of one look at the revocation list and refuses any field it does not know. */
export const parseConfirmResult = (body: unknown): ConfirmResult => {
  if (body === null || typeof body !== 'object' || Array.isArray(body)) return refuse('the result must be an object');
  const b = body as Record<string, unknown>;
  const allowed = ['outcome', 'fingerprint_sha256', 'source_url', 'revoked_at', 'list_issued_at', 'message'];
  for (const k of Object.keys(b)) if (!allowed.includes(k)) refuse(`the result has an unknown field ${JSON.stringify(k)}`);
  const outcome = b.outcome;
  if (outcome !== 'confirmed' && outcome !== 'not_yet' && outcome !== 'not_published' && outcome !== 'unavailable' && outcome !== 'expired') {
    return refuse('outcome must be one of: confirmed, not_yet, not_published, unavailable, expired');
  }
  const out: ConfirmResult = { outcome };
  if (b.fingerprint_sha256 !== undefined && b.fingerprint_sha256 !== '') {
    if (typeof b.fingerprint_sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(b.fingerprint_sha256)) refuse('fingerprint_sha256 must be 64 lowercase hex characters');
    out.fingerprintSha256 = b.fingerprint_sha256 as string;
  }
  if (b.source_url !== undefined) out.sourceUrl = readUrl(b.source_url);
  if (b.revoked_at !== undefined) out.revokedAt = readTime('revoked_at', b.revoked_at);
  if (b.list_issued_at !== undefined) out.listIssuedAt = readTime('list_issued_at', b.list_issued_at);
  if (b.message !== undefined) {
    if (typeof b.message !== 'string') refuse('message must be text');
    out.message = clean(b.message as string, 500);
  }
  if (outcome === 'confirmed' && (!out.fingerprintSha256 || !out.sourceUrl || !out.revokedAt)) refuse('a confirmed result needs fingerprint_sha256, source_url and revoked_at');
  if (outcome !== 'confirmed' && out.revokedAt) refuse('revoked_at belongs to a confirmed result only');
  return out;
};

/**
 * What one look does to the confirmation. `sinceRequestedMs` is the time since the
 * authority accepted the request. Pure, so it is tested without a database.
 */
export const confirmTransition = (r: ConfirmResult, checks: number, sinceRequestedMs: number): { state: ConfirmState; event: string | null; nextInMs: number | null } => {
  if (r.outcome === 'confirmed') return { state: 'CONFIRMED', event: 'REVOCATION_CONFIRMED', nextInMs: null };
  if (r.outcome === 'not_published') return { state: 'NOT_PUBLISHED', event: 'REVOCATION_NOT_PUBLISHED', nextInMs: null };
  if (r.outcome === 'expired') return { state: 'EXPIRED', event: 'REVOCATION_CHECK_ENDED', nextInMs: null };
  const wait = confirmDelayMs(checks);
  if (sinceRequestedMs + wait > CONFIRM_GIVE_UP_MS) return { state: 'UNCONFIRMED', event: 'REVOCATION_UNCONFIRMED', nextInMs: null };
  return { state: 'PENDING', event: null, nextInMs: wait };
};

const CODE_RE = /^[a-z0-9_]{1,40}$/;
const clean = (s: string, max: number) => s.replace(/[^\x20-\x7e]/g, ' ').slice(0, max);

/** Reads a runner's report and refuses any field it does not know. */
export const parseRevocationResult = (body: unknown): RevocationResult => {
  if (body === null || typeof body !== 'object' || Array.isArray(body)) return refuse('the result must be an object');
  const b = body as Record<string, unknown>;
  const allowed = ['outcome', 'fingerprint_sha256', 'already_revoked', 'error_code', 'message', 'retry_after_seconds'];
  for (const k of Object.keys(b)) if (!allowed.includes(k)) refuse(`the result has an unknown field ${JSON.stringify(k)}`);
  const outcome = b.outcome;
  if (outcome !== 'done' && outcome !== 'retry' && outcome !== 'failed' && outcome !== 'refused') return refuse('outcome must be one of: done, retry, failed, refused');
  const out: RevocationResult = { outcome };
  if (b.fingerprint_sha256 !== undefined) {
    if (typeof b.fingerprint_sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(b.fingerprint_sha256)) refuse('fingerprint_sha256 must be 64 lowercase hex characters');
    out.fingerprintSha256 = b.fingerprint_sha256 as string;
  }
  if (b.already_revoked !== undefined) {
    if (typeof b.already_revoked !== 'boolean') refuse('already_revoked must be true or false');
    out.alreadyRevoked = b.already_revoked as boolean;
  }
  if (b.error_code !== undefined) {
    if (typeof b.error_code !== 'string' || !CODE_RE.test(b.error_code)) refuse('error_code has a value that is not allowed');
    out.errorCode = b.error_code as string;
  }
  if (b.message !== undefined) {
    if (typeof b.message !== 'string') refuse('message must be text');
    out.message = clean(b.message as string, 500);
  }
  if (b.retry_after_seconds !== undefined) {
    const n = b.retry_after_seconds;
    if (typeof n !== 'number' || !Number.isInteger(n) || n < 1 || n > 86400) refuse('retry_after_seconds must be a whole number from 1 to 86400');
    out.retryAfterSeconds = n as number;
  }
  if (outcome === 'done' && !out.fingerprintSha256) refuse('fingerprint_sha256 of the revoked certificate is required');
  return out;
};

/** What a report does to an order. Pure, so it is tested without a database. */
export const revocationTransition = (r: RevocationResult, attempts: number): { state: RevocationState; event: string; retry: boolean } => {
  if (r.outcome === 'done') return { state: 'REQUESTED', event: 'REVOCATION_REQUESTED', retry: false };
  if (r.outcome === 'retry' && attempts < MAX_ATTEMPTS) return { state: 'QUEUED', event: 'REVOCATION_RETRY', retry: true };
  return { state: 'FAILED', event: r.outcome === 'refused' ? 'REVOCATION_REFUSED' : 'REVOCATION_FAILED', retry: false };
};

/** The envelope exactly as the approver produced it, rebuilt from the stored bytes. */
export const signedOfRevocation = (r: any): Signed => ({
  type: SIGNED_TYPE, alg: SIGNED_ALG, key_id: r.approver_key_id,
  body: Buffer.from(r.body, 'latin1').toString('base64'), signature: r.signature,
});

export const revocationView = (r: any) => ({
  id: r.id, bindingId: r.binding_id, fingerprintSha256: r.cert_fingerprint, serial: r.cert_serial, reason: r.reason,
  revokeInUse: r.revoke_in_use, state: r.state as RevocationState, alreadyRevoked: r.already_revoked,
  attempts: r.attempts, retryAt: r.state === 'QUEUED' ? r.not_before : null,
  errorCode: r.error_code, errorMessage: r.error_message, approverKeyId: r.approver_key_id,
  expiresAt: r.expires_at, createdBy: r.created_by, createdAt: r.created_at, updatedAt: r.updated_at, closedAt: r.closed_at,
  // Whether the authority has published the revocation. null until it accepted the request.
  confirmation: r.confirm_state ? {
    state: r.confirm_state as ConfirmState, checks: Number(r.confirm_checks || 0), checkedAt: r.confirm_checked_at || null,
    nextCheckAt: r.confirm_state === 'PENDING' ? r.confirm_next_at : null, closedAt: r.confirm_closed_at || null,
    revokedAt: r.confirm_revoked_at || null, source: r.confirm_source || null, message: r.confirm_message || null,
  } : null,
});

/**
 * Checks and stores an order uploaded in the console. Throws RevocationRefused with the
 * reason when the order may not be taken.
 */
export const storeRevocation = async (tenant: string, input: { order: unknown; certificatePem?: unknown }, by: { email: string; actor: string }, now = new Date()) => {
  const client = await pool.connect();
  try {
    let signed: Signed;
    let order: Revocation;
    let cert: CertToRevoke;
    try {
      signed = parseSigned(input.order);
      const k = await client.query(`SELECT public_key FROM clm_approver_keys WHERE tenant_name = $1 AND key_id = $2 AND status = 'active'`, [tenant, signed.key_id]);
      if (!k.rows.length) throw new ClmError('it is not signed by an active approver key of this tenant');
      order = verifyRevocation(signed, parsePublicKey(k.rows[0].public_key));
      if (order.tenant !== tenant) throw new ClmError(`it is for tenant "${order.tenant}", not "${tenant}"`);
      checkRevocationTime(order, now);
    } catch (e) {
      if (e instanceof ClmError) throw new RevocationRefused(400, `The revocation order was refused: ${e.message}.`);
      throw e;
    }

    await client.query('BEGIN');
    const b = await client.query(`SELECT id, installed_fingerprint, installed_cert_pem FROM clm_bindings WHERE tenant_name = $1 AND id = $2 FOR UPDATE`, [tenant, order.bindingId]);
    if (!b.rows.length) throw new RevocationRefused(400, `The revocation order was refused: this tenant has no binding "${order.bindingId}".`);

    const same = await client.query(`SELECT * FROM clm_revocations WHERE id = $1`, [order.orderId]);
    if (same.rows.length) {
      const row = same.rows[0];
      if (row.tenant_name === tenant && row.body_sha256 === order.bodySha256) { await client.query('ROLLBACK'); return { revocation: revocationView(row), alreadyOnRecord: true }; }
      throw new RevocationRefused(409, 'The revocation order was refused: a different order already uses this order ID.');
    }

    // The certificate is public. It comes with the upload, or from this binding's own records.
    let pem = input.certificatePem;
    if (pem === undefined || pem === null || pem === '') {
      if (b.rows[0].installed_fingerprint === order.fingerprintSha256) pem = b.rows[0].installed_cert_pem;
      else {
        const j = await client.query(
          `SELECT certificate_pem FROM clm_jobs WHERE tenant_name = $1 AND binding_id = $2 AND cert_fingerprint = $3 AND certificate_pem IS NOT NULL ORDER BY created_at DESC LIMIT 1`,
          [tenant, order.bindingId, order.fingerprintSha256]);
        pem = j.rows[0]?.certificate_pem;
      }
      if (!pem) throw new RevocationRefused(400, 'The revocation order was refused: this binding has no record of that certificate. Send the certificate with the order.');
    }
    try { cert = readCertToRevoke(pem, order); } catch (e) {
      if (e instanceof ClmError) throw new RevocationRefused(400, `The revocation order was refused: ${e.message}.`);
      throw e;
    }

    // Revoking the certificate a service presents takes the service out. The approver
    // must have signed for exactly that.
    if (b.rows[0].installed_fingerprint === order.fingerprintSha256 && !order.revokeInUse) {
      throw new RevocationRefused(409, 'The revocation order was refused: the service presents this certificate today. Renew the binding first, or have the approver sign the order with --even-if-in-use.');
    }
    const open = await client.query(`SELECT id FROM clm_revocations WHERE tenant_name = $1 AND cert_fingerprint = $2 AND state = 'QUEUED'`, [tenant, order.fingerprintSha256]);
    if (open.rows.length) throw new RevocationRefused(409, `The revocation order was refused: order ${open.rows[0].id} for this certificate is already waiting.`);

    const row = await client.query(
      `INSERT INTO clm_revocations (id, tenant_name, binding_id, body, body_sha256, signature, approver_key_id, cert_fingerprint, cert_serial, certificate_pem,
                                    reason, revoke_in_use, expires_at, created_by, created_at, updated_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15::timestamptz, $15::timestamptz) RETURNING *`,
      [order.orderId, tenant, order.bindingId, Buffer.from(signed.body, 'base64').toString('latin1'), order.bodySha256, signed.signature, signed.key_id,
        cert.fingerprintSha256, cert.serial, cert.pem, order.reason, order.revokeInUse, order.expiresAt, by.email, now]);
    await appendClmEvent(client, tenant, { eventType: 'REVOCATION_ORDERED', actor: by.actor, details: {
      order_id: order.orderId, binding_id: order.bindingId, fingerprint_sha256: cert.fingerprintSha256, serial: cert.serial, reason: order.reason,
      revoke_in_use: order.revokeInUse, body_sha256: order.bodySha256, approver_key_id: signed.key_id, expires_at: order.expiresAt.toISOString() } }, now);
    await client.query('COMMIT');
    return { revocation: revocationView(row.rows[0]), alreadyOnRecord: false };
  } catch (err) {
    await client.query('ROLLBACK').catch(() => undefined);
    throw err;
  } finally {
    client.release();
  }
};

/** Withdraws an order that no runner has carried out yet. A request the authority accepted cannot be withdrawn. */
export const cancelRevocation = async (tenant: string, id: string, actor: string, now = new Date()) => {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const r = await client.query(`SELECT * FROM clm_revocations WHERE id = $1 AND tenant_name = $2 FOR UPDATE`, [id, tenant]);
    const row = r.rows[0];
    if (!row) throw new RevocationRefused(404, 'No revocation order with that ID.');
    if (row.state !== 'QUEUED') throw new RevocationRefused(409, row.state === 'REQUESTED'
      ? 'The certificate authority already accepted this revocation. It cannot be withdrawn.' : 'This order is already closed.');
    if (row.lease_expires_at && new Date(row.lease_expires_at).getTime() > now.getTime()) {
      throw new RevocationRefused(409, 'A runner is carrying this order out now. Try again in a few minutes.');
    }
    const u = await client.query(
      `UPDATE clm_revocations SET state = 'CANCELLED', lease_device_id = NULL, lease_expires_at = NULL, not_before = NULL, updated_at = $2::timestamptz, closed_at = $2::timestamptz WHERE id = $1 RETURNING *`, [id, now]);
    await appendClmEvent(client, tenant, { eventType: 'REVOCATION_CANCELLED', actor, details: { order_id: id, binding_id: row.binding_id, fingerprint_sha256: row.cert_fingerprint } }, now);
    await client.query('COMMIT');
    return revocationView(u.rows[0]);
  } catch (err) {
    await client.query('ROLLBACK').catch(() => undefined);
    throw err;
  } finally {
    client.release();
  }
};

// The newest grant of the order's binding must name the runner, and must still be usable.
const RUNNER_MAY = `
  EXISTS (SELECT 1 FROM clm_grants g JOIN clm_approver_keys k ON k.tenant_name = g.tenant_name AND k.key_id = g.approver_key_id
           WHERE g.binding_id = r.binding_id AND g.version = (SELECT MAX(version) FROM clm_grants WHERE binding_id = r.binding_id)
             AND g.revoked_at IS NULL AND k.status = 'active' AND $2 = ANY(g.runner_keys))`;

/** Leases the oldest order this runner may carry out, or returns null. Two runners asking at once never get the same order. */
export const leaseRevocation = async (d: JobDevice, now = new Date()): Promise<{ id: string; signed: Signed; certificate_pem: string } | null> => {
  if (d.role !== 'runner') return null;
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    // Orders that ran out of time are closed first, so they stop blocking a new order.
    const stale = await client.query(
      `UPDATE clm_revocations SET state = 'FAILED', error_code = 'order_expired', error_message = 'no runner carried the order out before it expired',
              lease_device_id = NULL, lease_expires_at = NULL, not_before = NULL, updated_at = $2::timestamptz, closed_at = $2::timestamptz
        WHERE tenant_name = $1 AND state = 'QUEUED' AND expires_at <= $2::timestamptz AND (lease_expires_at IS NULL OR lease_expires_at <= $2::timestamptz)
        RETURNING id, binding_id, cert_fingerprint`, [d.tenant, now]);
    for (const s of stale.rows) {
      await appendClmEvent(client, d.tenant, { eventType: 'REVOCATION_FAILED', actor: 'system',
        details: { order_id: s.id, binding_id: s.binding_id, fingerprint_sha256: s.cert_fingerprint, error_code: 'order_expired' } }, now);
    }
    const c = await client.query(
      `SELECT r.* FROM clm_revocations r
        WHERE r.tenant_name = $1 AND r.state = 'QUEUED' AND r.expires_at > $3::timestamptz
          AND (r.lease_expires_at IS NULL OR r.lease_expires_at <= $3::timestamptz) AND (r.not_before IS NULL OR r.not_before <= $3::timestamptz)
          AND ${RUNNER_MAY}
        ORDER BY r.created_at, r.id LIMIT 1 FOR UPDATE OF r SKIP LOCKED`, [d.tenant, d.keySha256, now]);
    const row = c.rows[0];
    if (!row) { await client.query('COMMIT'); return null; }
    if (Number(row.attempts) >= MAX_ATTEMPTS) {
      await client.query(
        `UPDATE clm_revocations SET state = 'FAILED', error_code = 'too_many_attempts', error_message = $2, lease_device_id = NULL, lease_expires_at = NULL,
                updated_at = $3::timestamptz, closed_at = $3::timestamptz WHERE id = $1`, [row.id, `the order was started ${row.attempts} times without a result`, now]);
      await appendClmEvent(client, d.tenant, { eventType: 'REVOCATION_FAILED', actor: 'system',
        details: { order_id: row.id, binding_id: row.binding_id, fingerprint_sha256: row.cert_fingerprint, error_code: 'too_many_attempts' } }, now);
      await client.query('COMMIT');
      return null;
    }
    const leaseExpires = new Date(Math.floor((now.getTime() + LEASE_MS) / 1000) * 1000);
    await client.query(`UPDATE clm_revocations SET attempts = attempts + 1, lease_device_id = $2, lease_expires_at = $3, not_before = NULL, updated_at = $4 WHERE id = $1`,
      [row.id, d.id, leaseExpires, now]);
    await appendClmEvent(client, d.tenant, { eventType: 'REVOCATION_LEASED', actor: `device:${d.id}`,
      details: { order_id: row.id, binding_id: row.binding_id, fingerprint_sha256: row.cert_fingerprint, attempt: Number(row.attempts) + 1 } }, now);
    await client.query('COMMIT');
    return { id: row.id, signed: signedOfRevocation(row), certificate_pem: row.certificate_pem };
  } catch (err) {
    await client.query('ROLLBACK').catch(() => undefined);
    throw err;
  } finally {
    client.release();
  }
};

/** Records what a runner reports for an order it holds the lease on. */
export const reportRevocation = async (d: JobDevice, id: string, input: RevocationResult, now = new Date()): Promise<{ state: RevocationState }> => {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const r = await client.query(`SELECT * FROM clm_revocations WHERE id = $1 AND tenant_name = $2 FOR UPDATE`, [id, d.tenant]);
    const row = r.rows[0];
    // One answer whether the order does not exist, belongs to another device, or the lease ran out.
    if (!row || row.state !== 'QUEUED' || row.lease_device_id !== d.id || !row.lease_expires_at || new Date(row.lease_expires_at).getTime() <= now.getTime()) {
      throw new RevocationRefused(409, 'This device does not hold a lease on that revocation order.');
    }
    if (input.outcome === 'done' && input.fingerprintSha256 !== row.cert_fingerprint) {
      throw new RevocationRefused(400, 'The result was refused: the fingerprint is not that of the certificate this order names.');
    }
    const t = revocationTransition(input, Number(row.attempts));
    const notBefore = t.retry ? new Date(now.getTime() + retryDelayMs(Number(row.attempts), input.retryAfterSeconds)) : null;
    const closed = t.state !== 'QUEUED';
    const failed = t.state === 'FAILED' || t.retry;
    await client.query(
      `UPDATE clm_revocations SET state = $2, already_revoked = $3, lease_device_id = NULL, lease_expires_at = NULL, not_before = $4, error_code = $5, error_message = $6,
              updated_at = $7::timestamptz, closed_at = CASE WHEN $8::boolean THEN $7::timestamptz ELSE NULL END,
              confirm_state = $9, confirm_next_at = $10 WHERE id = $1`,
      [id, t.state, input.outcome === 'done' ? Boolean(input.alreadyRevoked) : null, notBefore,
        failed ? (input.errorCode || input.outcome) : null, failed ? (input.message || null) : null, now, closed,
        // A runner now looks for the revocation in the authority's list. A certificate that
        // was revoked earlier should be there already, so it is looked for at once.
        t.state === 'REQUESTED' ? 'PENDING' : null,
        t.state === 'REQUESTED' ? new Date(now.getTime() + (input.alreadyRevoked ? 0 : CONFIRM_FIRST_MS)) : null]);
    const details: Record<string, unknown> = { order_id: id, binding_id: row.binding_id, fingerprint_sha256: row.cert_fingerprint, serial: row.cert_serial, reason: row.reason };
    if (input.outcome === 'done') details.already_revoked = Boolean(input.alreadyRevoked);
    if (input.errorCode) details.error_code = input.errorCode;
    if (input.message) details.message = input.message;
    if (notBefore) details.retry_at = notBefore.toISOString();
    await appendClmEvent(client, d.tenant, { eventType: t.event, actor: `device:${d.id}`, details }, now);
    await client.query('COMMIT');
    return { state: t.state };
  } catch (err) {
    await client.query('ROLLBACK').catch(() => undefined);
    throw err;
  } finally {
    client.release();
  }
};

const notAfterOf = (pem: string): Date | null => {
  try { return new Date(new crypto.X509Certificate(pem).validTo); } catch { return null; }
};

/**
 * Hands a runner the next accepted revocation whose publication is due to be looked
 * for, or returns null. The runner fetches the revocation list the certificate names;
 * the server never does.
 */
export const leaseConfirmation = async (d: JobDevice, now = new Date()): Promise<{ id: string; signed: Signed; certificate_pem: string } | null> => {
  if (d.role !== 'runner') return null;
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    // Nobody looked in time (no runner, or the grant went away): say so, instead of waiting for ever.
    const stale = await client.query(
      `UPDATE clm_revocations SET confirm_state = 'UNCONFIRMED', confirm_message = 'no runner found the revocation in a published list within the time allowed',
              confirm_lease_device_id = NULL, confirm_lease_expires_at = NULL, confirm_next_at = NULL, confirm_closed_at = $2::timestamptz, updated_at = $2::timestamptz
        WHERE tenant_name = $1 AND confirm_state = 'PENDING' AND closed_at <= $3::timestamptz AND (confirm_lease_expires_at IS NULL OR confirm_lease_expires_at <= $2::timestamptz)
        RETURNING id, binding_id, cert_fingerprint, confirm_checks`, [d.tenant, now, new Date(now.getTime() - CONFIRM_GIVE_UP_MS - CONFIRM_MAX_GAP_MS)]);
    for (const s of stale.rows) {
      await appendClmEvent(client, d.tenant, { eventType: 'REVOCATION_UNCONFIRMED', actor: 'system',
        details: { order_id: s.id, binding_id: s.binding_id, fingerprint_sha256: s.cert_fingerprint, checks: Number(s.confirm_checks) } }, now);
    }
    for (;;) {
      const c = await client.query(
        `SELECT r.* FROM clm_revocations r
          WHERE r.tenant_name = $1 AND r.state = 'REQUESTED' AND r.confirm_state = 'PENDING' AND r.confirm_next_at <= $3::timestamptz
            AND (r.confirm_lease_expires_at IS NULL OR r.confirm_lease_expires_at <= $3::timestamptz)
            AND ${RUNNER_MAY}
          ORDER BY r.confirm_next_at, r.id LIMIT 1 FOR UPDATE OF r SKIP LOCKED`, [d.tenant, d.keySha256, now]);
      const row = c.rows[0];
      if (!row) { await client.query('COMMIT'); return null; }
      // Authorities drop expired certificates from their lists, so there is nothing left to find.
      const notAfter = notAfterOf(row.certificate_pem);
      if (notAfter && notAfter.getTime() <= now.getTime()) {
        await client.query(
          `UPDATE clm_revocations SET confirm_state = 'EXPIRED', confirm_message = 'the certificate expired before the revocation was seen in a published list',
                  confirm_next_at = NULL, confirm_closed_at = $2::timestamptz, updated_at = $2::timestamptz WHERE id = $1`, [row.id, now]);
        await appendClmEvent(client, d.tenant, { eventType: 'REVOCATION_CHECK_ENDED', actor: 'system',
          details: { order_id: row.id, binding_id: row.binding_id, fingerprint_sha256: row.cert_fingerprint, checks: Number(row.confirm_checks), outcome: 'expired' } }, now);
        continue;
      }
      const leaseExpires = new Date(Math.floor((now.getTime() + LEASE_MS) / 1000) * 1000);
      await client.query(`UPDATE clm_revocations SET confirm_lease_device_id = $2, confirm_lease_expires_at = $3, updated_at = $4 WHERE id = $1`, [row.id, d.id, leaseExpires, now]);
      await client.query('COMMIT');
      return { id: row.id, signed: signedOfRevocation(row), certificate_pem: row.certificate_pem };
    }
  } catch (err) {
    await client.query('ROLLBACK').catch(() => undefined);
    throw err;
  } finally {
    client.release();
  }
};

/** Records what a runner found in the authority's revocation list. */
export const reportConfirmation = async (d: JobDevice, id: string, input: ConfirmResult, now = new Date()): Promise<{ confirmation: ConfirmState }> => {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const r = await client.query(`SELECT * FROM clm_revocations WHERE id = $1 AND tenant_name = $2 FOR UPDATE`, [id, d.tenant]);
    const row = r.rows[0];
    if (!row || row.confirm_state !== 'PENDING' || row.confirm_lease_device_id !== d.id || !row.confirm_lease_expires_at || new Date(row.confirm_lease_expires_at).getTime() <= now.getTime()) {
      throw new RevocationRefused(409, 'This device does not hold a lease on a check of that revocation order.');
    }
    if (input.fingerprintSha256 && input.fingerprintSha256 !== row.cert_fingerprint) {
      throw new RevocationRefused(400, 'The result was refused: the fingerprint is not that of the certificate this order names.');
    }
    if (input.revokedAt && input.revokedAt.getTime() > now.getTime() + 24 * 3600 * 1000) {
      throw new RevocationRefused(400, 'The result was refused: revoked_at is in the future.');
    }
    const checks = Number(row.confirm_checks) + 1;
    const t = confirmTransition(input, checks, now.getTime() - new Date(row.closed_at).getTime());
    const closed = t.state !== 'PENDING';
    const message = t.state === 'UNCONFIRMED'
      ? `not seen in a published list within ${Math.round(CONFIRM_GIVE_UP_MS / 86400000)} days${input.message ? `; last answer: ${input.message}` : ''}`.slice(0, 500)
      : (input.message || null);
    await client.query(
      `UPDATE clm_revocations SET confirm_state = $2, confirm_checks = $3, confirm_checked_at = $4::timestamptz, confirm_lease_device_id = NULL, confirm_lease_expires_at = NULL,
              confirm_next_at = $5, confirm_closed_at = CASE WHEN $6::boolean THEN $4::timestamptz ELSE NULL END,
              confirm_revoked_at = $7, confirm_source = $8, confirm_message = $9, updated_at = $4::timestamptz WHERE id = $1`,
      [id, t.state, checks, now, t.nextInMs === null ? null : new Date(now.getTime() + t.nextInMs), closed,
        t.state === 'CONFIRMED' ? input.revokedAt : null, input.sourceUrl || null, t.state === 'CONFIRMED' ? null : message]);
    // One event when the answer is final. A look that found nothing yet is not an event.
    if (t.event) {
      const details: Record<string, unknown> = { order_id: id, binding_id: row.binding_id, fingerprint_sha256: row.cert_fingerprint, serial: row.cert_serial, checks };
      if (input.sourceUrl) details.source_url = input.sourceUrl;
      if (t.state === 'CONFIRMED') details.revoked_at = input.revokedAt!.toISOString();
      if (input.listIssuedAt) details.list_issued_at = input.listIssuedAt.toISOString();
      if (t.state !== 'CONFIRMED' && message) details.message = message;
      await appendClmEvent(client, d.tenant, { eventType: t.event, actor: `device:${d.id}`, details }, now);
    }
    await client.query('COMMIT');
    return { confirmation: t.state };
  } catch (err) {
    await client.query('ROLLBACK').catch(() => undefined);
    throw err;
  } finally {
    client.release();
  }
};

/**
 * The orders a helper should know about: every order for a binding that lives on it
 * that is waiting or was accepted by the authority. The helper checks each signature
 * itself and never puts one of those certificates back in service.
 */
export const revocationsForHelper = async (d: JobDevice): Promise<{ signed: Signed }[]> => {
  if (d.role !== 'helper') return [];
  const r = await pool.query(
    `SELECT r.body, r.signature, r.approver_key_id FROM clm_revocations r JOIN clm_bindings b ON b.id = r.binding_id
      WHERE r.tenant_name = $1 AND b.device_id = $2 AND r.state IN ('QUEUED', 'REQUESTED') ORDER BY r.created_at DESC LIMIT 500`, [d.tenant, d.id]);
  return r.rows.map(row => ({ signed: signedOfRevocation(row) }));
};

export { parseRevocation };
