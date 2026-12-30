/**
 * The CLM audit log: one hash chain per tenant.
 *
 * Each event's hash covers its own content and the hash of the event before it, so
 * removing, reordering or editing an event breaks every hash after it. Anyone can
 * check an export without QuarkShield, using `quarkshield-approver verify-audit`
 * (agent/clm/audit.go computes the same hash).
 *
 * What the chain does not prove by itself: that nothing was cut from the end. For
 * that, a customer compares the head hash with a copy kept outside QuarkShield.
 */
import crypto from 'crypto';
import type { PoolClient } from 'pg';
import pool from '../config/db';
import { canonical, ClmError } from './clmAuthority';

export const GENESIS_HASH = '0'.repeat(64);

export interface ClmEvent {
  seq: number;
  event_type: string;
  job_id: string;      // empty when the event is not about a job
  actor: string;
  body: string;        // canonical JSON text
  prev_hash: string;
  hash: string;
  created_at: string;  // ISO time with milliseconds
}

export interface ClmAuditExport { tenant: string; exported_at: string; count: number; head_hash: string; events: ClmEvent[] }

export const eventHash = (tenant: string, e: Omit<ClmEvent, 'hash'>): string =>
  crypto.createHash('sha256').update(canonical({
    tenant, seq: e.seq, event_type: e.event_type, job_id: e.job_id, actor: e.actor,
    body: e.body, prev_hash: e.prev_hash, created_at: e.created_at,
  })).digest('hex');

/** Checks every link of an exported chain. Throws ClmError naming the first bad event. */
export const verifyChain = (x: ClmAuditExport): void => {
  if (!x || typeof x.tenant !== 'string' || !x.tenant) throw new ClmError('the export names no tenant');
  if (!Array.isArray(x.events) || x.count !== x.events.length) throw new ClmError(`the export says ${x.count} events but holds ${x.events?.length ?? 0}`);
  let prev = GENESIS_HASH;
  x.events.forEach((e, i) => {
    if (e.seq !== i + 1) throw new ClmError(`event ${i + 1} is missing or out of order (found seq ${e.seq})`);
    if (e.prev_hash !== prev) throw new ClmError(`event ${e.seq} does not follow the event before it`);
    let bodyOk = false;
    try { bodyOk = canonical(JSON.parse(e.body)) === e.body; } catch { bodyOk = false; }
    if (!bodyOk) throw new ClmError(`event ${e.seq} has a body that is not canonical JSON`);
    if (eventHash(x.tenant, e) !== e.hash) throw new ClmError(`event ${e.seq} was changed after it was written`);
    prev = e.hash;
  });
  if (x.head_hash !== prev) throw new ClmError('the head hash does not match the last event');
};

export interface NewClmEvent { eventType: string; actor: string; jobId?: string | null; details: Record<string, unknown> }

/**
 * Appends an event inside the caller's transaction. The tenant's chain is locked until
 * that transaction ends, so two writers cannot take the same sequence number, and the
 * event is written only if the change it records is committed.
 */
export const appendClmEvent = async (client: PoolClient, tenant: string, ev: NewClmEvent, now = new Date()): Promise<ClmEvent> => {
  await client.query(`SELECT pg_advisory_xact_lock(hashtext($1))`, [`clm_events:${tenant}`]);
  const last = await client.query(`SELECT seq, hash FROM clm_job_events WHERE tenant_name = $1 ORDER BY seq DESC LIMIT 1`, [tenant]);
  const base = {
    seq: last.rows.length ? Number(last.rows[0].seq) + 1 : 1,
    event_type: ev.eventType,
    job_id: ev.jobId || '',
    actor: ev.actor,
    body: canonical(ev.details),
    prev_hash: last.rows.length ? String(last.rows[0].hash) : GENESIS_HASH,
    created_at: now.toISOString(),
  };
  const event: ClmEvent = { ...base, hash: eventHash(tenant, base) };
  await client.query(
    `INSERT INTO clm_job_events (tenant_name, seq, job_id, event_type, actor, body, prev_hash, hash, created_at)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
    [tenant, event.seq, ev.jobId || null, event.event_type, event.actor, event.body, event.prev_hash, event.hash, event.created_at]);
  return event;
};

/** The tenant's whole chain, oldest first. */
export const exportClmEvents = async (tenant: string, now = new Date()): Promise<ClmAuditExport> => {
  const r = await pool.query(
    `SELECT seq, event_type, job_id, actor, body, prev_hash, hash, created_at FROM clm_job_events WHERE tenant_name = $1 ORDER BY seq`, [tenant]);
  const events: ClmEvent[] = r.rows.map(row => ({
    seq: Number(row.seq), event_type: row.event_type, job_id: row.job_id || '', actor: row.actor, body: row.body,
    prev_hash: row.prev_hash, hash: row.hash, created_at: new Date(row.created_at).toISOString(),
  }));
  return {
    tenant, exported_at: now.toISOString(), count: events.length,
    head_hash: events.length ? events[events.length - 1].hash : GENESIS_HASH, events,
  };
};

/** Details of an event that the console's activity list may show. Everything else stays in the export. */
const ACTIVITY_DETAILS = ['binding_id', 'device_id', 'label', 'host', 'role', 'key_id', 'error_code', 'trigger', 'state', 'plan', 'grant_version', 'order_id', 'reason', 'kind', 'profile', 'classical_clients', 'key_exchange_group'] as const;

export interface ClmActivityItem { seq: number; eventType: string; jobId: string | null; actor: string; createdAt: string; details: Record<string, string | number> }

/** Picks the short, displayable details out of an event body. Pure, so it can be tested without a database. */
export const activityDetails = (body: string): Record<string, string | number> => {
  let parsed: unknown;
  try { parsed = JSON.parse(body); } catch { return {}; }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return {};
  const out: Record<string, string | number> = {};
  for (const k of ACTIVITY_DETAILS) {
    const v = (parsed as Record<string, unknown>)[k];
    if (typeof v === 'number' && Number.isFinite(v)) out[k] = v;
    else if (typeof v === 'string' && v) out[k] = v.length > 200 ? `${v.slice(0, 200)}…` : v;
  }
  return out;
};

/** The tenant's latest events, newest first, for the console. Not a substitute for the export: no hashes, short details. */
export const recentClmEvents = async (tenant: string, limit = 100): Promise<ClmActivityItem[]> => {
  const n = Math.max(1, Math.min(200, Math.floor(limit) || 100));
  const r = await pool.query(
    `SELECT seq, event_type, job_id, actor, body, created_at FROM clm_job_events WHERE tenant_name = $1 ORDER BY seq DESC LIMIT $2`, [tenant, n]);
  return r.rows.map(row => ({
    seq: Number(row.seq), eventType: row.event_type, jobId: row.job_id || null, actor: row.actor,
    createdAt: new Date(row.created_at).toISOString(), details: activityDetails(row.body),
  }));
};
