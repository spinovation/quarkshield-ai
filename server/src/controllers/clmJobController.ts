import { Request, Response } from 'express';
import pool from '../config/db';
import { ClmError, parseGrant } from '../lib/clmAuthority';
import { appendClmEvent } from '../lib/clmEvents';
import { cancellable, parseResult } from '../lib/clmJobs';
import { JobRefused, leaseNextJob, reportJobResult, startJob } from '../lib/clmJobStore';
import { readInstalledCert } from '../lib/clmSchedule';
import { tenantOf, refusePlatformRole, actorOf } from './clmController';
import { clmDeviceOf } from './clmDeviceController';

/**
 * Jobs: one renewal of one binding under one grant.
 *
 * The console starts and cancels jobs and passes public material between devices. It
 * decides nothing about what a job does: each device checks the job against the grant
 * it verified itself. A job is started by hand here, or by the scheduler (clmScheduler)
 * once the certificate is due under the grant's renewal rule.
 */

const BINDING_ID_RE = /^bnd_[a-z0-9_]{1,40}_[0-9a-f]{6}$/;
const JOB_ID_RE = /^job_[0-9a-f]{20}$/;

const jobView = (r: any) => ({
  id: r.id, bindingId: r.binding_id, grantId: r.grant_id, grantVersion: r.grant_version, trigger: r.trigger, kind: r.kind || 'certificate',
  // Set when the approver's emergency order started this job. It does not wait for a maintenance window.
  emergencyOrderId: r.emergency_order_id || null,
  state: r.state, inProgress: r.active, attempts: r.attempts,
  leasedBy: r.lease_expires_at && new Date(r.lease_expires_at).getTime() > Date.now() ? r.lease_device_id : null,
  leaseExpiresAt: r.lease_expires_at, retryAt: r.state === 'RETRY_WAIT' ? r.not_before : null,
  // The certificate is issued and waits for the next maintenance window of the grant.
  waitingForWindowUntil: r.state === 'ISSUED' && r.not_before && new Date(r.not_before).getTime() > Date.now() ? r.not_before : null,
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
    const started = await startJob(client as any, tenant, bindingId, { trigger: 'manual', createdBy: req.user?.email || 'unknown', actor: actorOf(req) }, now);
    if ('refusal' in started) {
      await client.query('ROLLBACK');
      return res.status(started.refusal[0]).json({ error: started.refusal[1] });
    }
    const row = { rows: [started.job] };
    await client.query('COMMIT');
    res.status(201).json({ tenant, job: jobView(row.rows[0]) });
  } catch (err) {
    await client.query('ROLLBACK').catch(() => undefined);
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
    await appendClmEvent(client, tenant, { eventType: 'JOB_CANCELLED', actor: actorOf(req), jobId: id, details: { binding_id: j.binding_id, from_state: j.state, ...(j.kind === 'key_exchange' ? { kind: j.kind } : {}) } }, now);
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

// POST /api/clm/device/bindings/:id/installed  { certificate_pem }
// A helper says which certificate is installed for one of its bindings. The scheduler
// counts the next renewal from its dates. A helper that reported a false certificate could
// only bring a renewal forward, and the grant limits how many may start in a week.
export const reportClmInstalled = async (req: Request, res: Response) => {
  const d = clmDeviceOf(req);
  const id = String(req.params.id || '');
  const body = req.body;
  if (d.role !== 'helper' || !BINDING_ID_RE.test(id)) return res.status(404).json({ error: 'This device has no binding with that ID.' });
  if (body === null || typeof body !== 'object' || Array.isArray(body) || Object.keys(body).some(k => k !== 'certificate_pem')) {
    return res.status(400).json({ error: 'Send certificate_pem and nothing else.' });
  }
  let cert;
  try { cert = readInstalledCert(body.certificate_pem); } catch (e) {
    if (e instanceof ClmError) return res.status(400).json({ error: `The report was refused: ${e.message}.` });
    throw e;
  }
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const now = new Date();
    const b = await client.query(`SELECT installed_fingerprint FROM clm_bindings WHERE id = $1 AND tenant_name = $2 AND device_id = $3 FOR UPDATE`, [id, d.tenant, d.id]);
    if (!b.rows.length) { await client.query('ROLLBACK'); return res.status(404).json({ error: 'This device has no binding with that ID.' }); }
    const changed = b.rows[0].installed_fingerprint !== cert.fingerprintSha256;
    await client.query(
      `UPDATE clm_bindings SET installed_fingerprint = $2, installed_serial = $3, installed_not_before = $4, installed_not_after = $5, installed_reported_at = $6, installed_cert_pem = $7 WHERE id = $1`,
      [id, cert.fingerprintSha256, cert.serial, cert.notBefore, cert.notAfter, now, cert.pem]);
    if (changed) {
      await appendClmEvent(client, d.tenant, { eventType: 'CERT_REPORTED', actor: `device:${d.id}`,
        details: { binding_id: id, fingerprint_sha256: cert.fingerprintSha256, serial: cert.serial, not_before: cert.notBefore.toISOString(), not_after: cert.notAfter.toISOString() } }, now);
    }
    await client.query('COMMIT');
    res.json({ bindingId: id, fingerprintSha256: cert.fingerprintSha256, notAfter: cert.notAfter.toISOString(), changed });
  } catch (err) {
    await client.query('ROLLBACK').catch(() => undefined);
    console.error('Error recording an installed certificate:', err);
    res.status(500).json({ error: 'Could not record the certificate.' });
  } finally {
    client.release();
  }
};

// Bindings whose newest grant names this runner, can be used, and asks for renewal information.
const RUNNER_BINDINGS = `
  SELECT b.id, b.installed_fingerprint, b.installed_cert_pem, b.ari_fingerprint, b.ari_window_start, b.ari_window_end, g.body
    FROM clm_bindings b
    JOIN LATERAL (SELECT * FROM clm_grants g WHERE g.binding_id = b.id ORDER BY g.version DESC LIMIT 1) g ON true
    JOIN clm_approver_keys k ON k.tenant_name = g.tenant_name AND k.key_id = g.approver_key_id
   WHERE b.tenant_name = $1 AND b.managed_by = 'clm' AND b.installed_cert_pem IS NOT NULL
     AND $2 = ANY(g.runner_keys) AND g.revoked_at IS NULL AND g.expires_at > $3 AND k.status = 'active'
     AND ($4::text IS NULL OR b.id = $4)
   ORDER BY b.id LIMIT 500`;

const asksForRenewalInfo = (body: string): boolean => {
  try { return parseGrant(Buffer.from(body, 'latin1')).renewal.useAri; } catch (e) {
    if (e instanceof ClmError) return false;
    throw e;
  }
};

// GET /api/clm/device/renewal-info
// A runner asks which installed certificates it should get renewal information for (ARI,
// RFC 9773). It gets only bindings whose grant names its key and sets use_ari.
export const getClmRenewalChecks = async (req: Request, res: Response) => {
  try {
    const d = clmDeviceOf(req);
    if (d.role !== 'runner') return res.json({ bindings: [] });
    const r = await pool.query(RUNNER_BINDINGS, [d.tenant, d.keySha256, new Date(), null]);
    res.json({ bindings: r.rows.filter(row => asksForRenewalInfo(row.body)).map(row => ({ binding_id: row.id, certificate_pem: row.installed_cert_pem })) });
  } catch (err) {
    console.error('Error listing certificates for renewal information:', err);
    res.status(500).json({ error: 'Could not list the certificates.' });
  }
};

const ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z$/;
const FINGERPRINT_RE = /^[0-9a-f]{64}$/;
const HTTPS_RE = /^https:\/\/[A-Za-z0-9.-]{1,253}(:\d{1,5})?(\/[\x21-\x7e]*)?$/;
const MAX_WINDOW_MS = 400 * 24 * 3600 * 1000;

// POST /api/clm/device/bindings/:id/renewal-info  { fingerprint_sha256, window_start, window_end, explanation_url? }
// A runner passes on when the certificate authority suggests renewing the installed
// certificate. The scheduler uses it in place of the share of lifetime, within limits
// (clmSchedule). A runner that passed on a false window could bring a renewal forward,
// which the grant's weekly limit bounds, or put it off no later than the last tenth of
// the certificate's lifetime.
export const reportClmRenewalInfo = async (req: Request, res: Response) => {
  const d = clmDeviceOf(req);
  const id = String(req.params.id || '');
  const body = req.body;
  if (d.role !== 'runner' || !BINDING_ID_RE.test(id)) return res.status(404).json({ error: 'This device has no binding with that ID.' });
  const allowed = ['fingerprint_sha256', 'window_start', 'window_end', 'explanation_url'];
  if (body === null || typeof body !== 'object' || Array.isArray(body) || Object.keys(body).some(k => !allowed.includes(k))) {
    return res.status(400).json({ error: 'Send fingerprint_sha256, window_start, window_end and, if there is one, explanation_url.' });
  }
  const { fingerprint_sha256: fingerprint, window_start: startText, window_end: endText, explanation_url: url } = body;
  if (typeof fingerprint !== 'string' || !FINGERPRINT_RE.test(fingerprint)) return res.status(400).json({ error: 'fingerprint_sha256 must be 64 lowercase hex characters.' });
  if (typeof startText !== 'string' || typeof endText !== 'string' || !ISO_RE.test(startText) || !ISO_RE.test(endText)) {
    return res.status(400).json({ error: 'window_start and window_end must be times in UTC, such as 2027-03-01T00:00:00Z.' });
  }
  const start = new Date(startText), end = new Date(endText);
  if (!Number.isFinite(start.getTime()) || !Number.isFinite(end.getTime()) || end.getTime() <= start.getTime() || end.getTime() - start.getTime() > MAX_WINDOW_MS) {
    return res.status(400).json({ error: 'window_end must be after window_start, and no more than 400 days after it.' });
  }
  if (url !== undefined && (typeof url !== 'string' || url.length > 500 || !HTTPS_RE.test(url))) {
    return res.status(400).json({ error: 'explanation_url must be an https address of at most 500 characters.' });
  }
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const now = new Date();
    const r = await client.query(RUNNER_BINDINGS, [d.tenant, d.keySha256, now, id]);
    const row = r.rows[0];
    if (!row || !asksForRenewalInfo(row.body)) { await client.query('ROLLBACK'); return res.status(404).json({ error: 'This device has no binding with that ID.' }); }
    if (row.installed_fingerprint !== fingerprint) {
      await client.query('ROLLBACK');
      return res.status(409).json({ error: 'That is not the certificate installed for this binding now.' });
    }
    const changed = row.ari_fingerprint !== fingerprint || !row.ari_window_start || !row.ari_window_end
      || new Date(row.ari_window_start).getTime() !== start.getTime() || new Date(row.ari_window_end).getTime() !== end.getTime();
    await client.query(
      `UPDATE clm_bindings SET ari_fingerprint = $2, ari_window_start = $3, ari_window_end = $4, ari_explanation_url = $5, ari_checked_at = $6 WHERE id = $1`,
      [id, fingerprint, start, end, url ?? null, now]);
    if (changed) {
      await appendClmEvent(client, d.tenant, { eventType: 'RENEWAL_INFO_REPORTED', actor: `device:${d.id}`,
        details: { binding_id: id, fingerprint_sha256: fingerprint, window_start: start.toISOString(), window_end: end.toISOString(), ...(url ? { explanation_url: url } : {}) } }, now);
    }
    await client.query('COMMIT');
    res.json({ bindingId: id, changed });
  } catch (err) {
    await client.query('ROLLBACK').catch(() => undefined);
    console.error('Error recording renewal information:', err);
    res.status(500).json({ error: 'Could not record the renewal information.' });
  } finally {
    client.release();
  }
};
