import { Request, Response } from 'express';
import pool from '../config/db';
import { ClmError, parseGrant } from '../lib/clmAuthority';
import { appendClmEvent } from '../lib/clmEvents';
import { cancellable, parseResult } from '../lib/clmJobs';
import { JobRefused, grantProblem, leaseNextJob, newJobId, reportJobResult } from '../lib/clmJobStore';
import { tenantOf, refusePlatformRole, actorOf } from './clmController';
import { clmDeviceOf } from './clmDeviceController';

/**
 * Jobs: one renewal of one binding under one grant.
 *
 * The console starts and cancels jobs and passes public material between devices. It
 * decides nothing about what a job does: each device checks the job against the grant
 * it verified itself. A job can be started by hand here; starting one automatically
 * before a certificate expires is not built yet.
 */

const BINDING_ID_RE = /^bnd_[a-z0-9_]{1,40}_[0-9a-f]{6}$/;
const JOB_ID_RE = /^job_[0-9a-f]{20}$/;

const jobView = (r: any) => ({
  id: r.id, bindingId: r.binding_id, grantId: r.grant_id, grantVersion: r.grant_version, trigger: r.trigger,
  state: r.state, inProgress: r.active, attempts: r.attempts,
  leasedBy: r.lease_expires_at && new Date(r.lease_expires_at).getTime() > Date.now() ? r.lease_device_id : null,
  leaseExpiresAt: r.lease_expires_at, retryAt: r.not_before,
  certificate: r.cert_fingerprint ? { fingerprintSha256: r.cert_fingerprint, serial: r.cert_serial, notAfter: r.cert_not_after } : null,
  errorCode: r.error_code, errorMessage: r.error_message,
  createdBy: r.created_by, createdAt: r.created_at, updatedAt: r.updated_at, closedAt: r.closed_at,
});

// GET /api/clm/jobs?bindingId=
export const listClmJobs = async (req: Request, res: Response) => {
  try {
    const tenant = tenantOf(req, res);
    if (!tenant) return;
    const bindingId = typeof req.query.bindingId === 'string' && BINDING_ID_RE.test(req.query.bindingId) ? req.query.bindingId : null;
    const r = await pool.query(
      `SELECT * FROM clm_jobs WHERE tenant_name = $1 AND ($2::text IS NULL OR binding_id = $2) ORDER BY created_at DESC, id LIMIT 200`, [tenant, bindingId]);
    res.json({ tenant, jobs: r.rows.map(jobView) });
  } catch (err) {
    console.error('Error listing CLM jobs:', err);
    res.status(500).json({ error: 'Could not load the jobs.' });
  }
};

// POST /api/clm/jobs  { bindingId }  — starts a renewal by hand, under the binding's current grant.
export const createClmJob = async (req: Request, res: Response) => {
  if (refusePlatformRole(req, res)) return;
  const tenant = tenantOf(req, res);
  if (!tenant) return;
  const bindingId = String(req.body?.bindingId || '');
  if (!BINDING_ID_RE.test(bindingId)) return res.status(400).json({ error: 'Send the ID of the binding to renew.' });

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const now = new Date();
    const b = await client.query(
      `SELECT b.paused, d.status AS device_status FROM clm_bindings b JOIN clm_devices d ON d.id = b.device_id WHERE b.tenant_name = $1 AND b.id = $2 FOR UPDATE OF b`,
      [tenant, bindingId]);
    const g = b.rows.length ? await client.query(`SELECT * FROM clm_grants WHERE binding_id = $1 ORDER BY version DESC LIMIT 1`, [bindingId]) : { rows: [] as any[] };
    let refusal: [number, string] | null = null;
    if (!b.rows.length) refusal = [404, 'No binding with that ID.'];
    else if (b.rows[0].paused) refusal = [409, 'This binding is paused. Resume it before starting a renewal.'];
    else if (b.rows[0].device_status !== 'active') refusal = [409, 'The helper device of this binding is revoked.'];
    else if (!g.rows.length) refusal = [409, 'This binding has no grant yet. The approver must sign one first.'];
    else {
      const problem = await grantProblem(client as any, tenant, bindingId, Number(g.rows[0].version), now);
      if (problem) refusal = [409, `A renewal cannot start: ${problem}.`];
    }
    if (!refusal) {
      const grant = parseGrant(Buffer.from(g.rows[0].body, 'latin1'));
      const runners = await client.query(
        `SELECT 1 FROM clm_devices WHERE tenant_name = $1 AND role = 'runner' AND status = 'active' AND key_sha256 = ANY($2) LIMIT 1`, [tenant, grant.runnerKeySha256]);
      if (!runners.rows.length) refusal = [409, 'A renewal cannot start: none of the runners named in the grant is active.'];
      else {
        // The approver set how many orders a week this binding may place.
        const recent = await client.query(`SELECT COUNT(*)::int AS n FROM clm_jobs WHERE binding_id = $1 AND created_at > $2::timestamptz - interval '7 days' AND state <> 'CANCELLED'`, [bindingId, now]);
        if (recent.rows[0].n >= grant.renewal.maxOrdersPerSevenDays) {
          refusal = [429, `A renewal cannot start: the grant allows ${grant.renewal.maxOrdersPerSevenDays} in 7 days, and ${recent.rows[0].n} were started.`];
        } else {
          const active = await client.query(`SELECT id FROM clm_jobs WHERE binding_id = $1 AND active`, [bindingId]);
          if (active.rows.length) refusal = [409, `This binding already has a renewal in progress (${active.rows[0].id}).`];
        }
      }
    }
    if (refusal) {
      await client.query('ROLLBACK');
      return res.status(refusal[0]).json({ error: refusal[1] });
    }
    const id = newJobId();
    const row = await client.query(
      `INSERT INTO clm_jobs (id, tenant_name, binding_id, grant_id, grant_version, trigger, created_by, created_at, updated_at)
       VALUES ($1, $2, $3, $4, $5, 'manual', $6, $7::timestamptz, $7::timestamptz) RETURNING *`,
      [id, tenant, bindingId, g.rows[0].grant_id, g.rows[0].version, req.user?.email || 'unknown', now]);
    await appendClmEvent(client, tenant, { eventType: 'JOB_SCHEDULED', actor: actorOf(req), jobId: id,
      details: { binding_id: bindingId, grant_id: g.rows[0].grant_id, grant_version: Number(g.rows[0].version), trigger: 'manual' } }, now);
    await client.query('COMMIT');
    res.status(201).json({ tenant, job: jobView(row.rows[0]) });
  } catch (err) {
    await client.query('ROLLBACK').catch(() => undefined);
    if (err instanceof ClmError) return res.status(409).json({ error: `A renewal cannot start: the stored grant cannot be read (${err.message}).` });
    console.error('Error creating a CLM job:', err);
    res.status(500).json({ error: 'Could not start the renewal.' });
  } finally {
    client.release();
  }
};

// POST /api/clm/jobs/:id/cancel — stops a job before the certificate switch, or closes one that needed a person.
export const cancelClmJob = async (req: Request, res: Response) => {
  if (refusePlatformRole(req, res)) return;
  const tenant = tenantOf(req, res);
  if (!tenant) return;
  const id = String(req.params.id || '');
  if (!JOB_ID_RE.test(id)) return res.status(404).json({ error: 'No job with that ID.' });
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const now = new Date();
    const r = await client.query(`SELECT * FROM clm_jobs WHERE id = $1 AND tenant_name = $2 FOR UPDATE`, [id, tenant]);
    const j = r.rows[0];
    if (!j) { await client.query('ROLLBACK'); return res.status(404).json({ error: 'No job with that ID.' }); }
    if (!j.active) { await client.query('ROLLBACK'); return res.status(409).json({ error: `This job has already ended (${j.state}).` }); }
    const state = j.state === 'RETRY_WAIT' ? j.resume_state : j.state;
    if (!cancellable(j.state) || !cancellable(state)) {
      await client.query('ROLLBACK');
      return res.status(409).json({ error: 'The helper is switching certificates on the host. The job cannot be cancelled now: it will finish or roll back.' });
    }
    const upd = await client.query(
      `UPDATE clm_jobs SET state = 'CANCELLED', resume_state = NULL, active = false, lease_device_id = NULL, lease_expires_at = NULL, not_before = NULL,
              updated_at = $2::timestamptz, closed_at = $2::timestamptz WHERE id = $1 RETURNING *`, [id, now]);
    await appendClmEvent(client, tenant, { eventType: 'JOB_CANCELLED', actor: actorOf(req), jobId: id, details: { binding_id: j.binding_id, from_state: j.state } }, now);
    await client.query('COMMIT');
    res.json({ tenant, job: jobView(upd.rows[0]) });
  } catch (err) {
    await client.query('ROLLBACK').catch(() => undefined);
    console.error('Error cancelling a CLM job:', err);
    res.status(500).json({ error: 'Could not cancel the job.' });
  } finally {
    client.release();
  }
};

// POST /api/clm/device/lease — the next step this device may carry out, or { job: null }.
export const leaseClmJob = async (req: Request, res: Response) => {
  try {
    const leased = await leaseNextJob(clmDeviceOf(req));
    res.json(leased || { job: null });
  } catch (err) {
    console.error('Error leasing a CLM job:', err);
    res.status(500).json({ error: 'Could not look for a job.' });
  }
};

// POST /api/clm/device/jobs/:id/result  { step, outcome, ... }
export const reportClmJobResult = async (req: Request, res: Response) => {
  try {
    const id = String(req.params.id || '');
    if (!JOB_ID_RE.test(id)) return res.status(409).json({ error: 'This device does not hold a lease on that job.' });
    let input;
    try { input = parseResult(req.body); } catch (e) {
      if (e instanceof ClmError) return res.status(400).json({ error: `The result was refused: ${e.message}.` });
      throw e;
    }
    res.json(await reportJobResult(clmDeviceOf(req), id, input));
  } catch (err) {
    if (err instanceof JobRefused) return res.status(err.status).json({ error: err.message });
    console.error('Error recording a CLM job result:', err);
    res.status(500).json({ error: 'Could not record the result.' });
  }
};
