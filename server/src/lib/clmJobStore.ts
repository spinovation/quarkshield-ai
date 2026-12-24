/**
 * CLM job queue: leasing a step to a device and recording what the device reports.
 * Every change and the event that records it are written in one transaction.
 */
import crypto from 'crypto';
import pool from '../config/db';
import { ClmError, Grant, parseGrant, stepRole } from './clmAuthority';
import { appendClmEvent } from './clmEvents';
import {
  JobState, LEASE_MS, MAX_ATTEMPTS, ResultInput, checkCsr, leasableStates, midSwitch, namesOutsideGrant, nextStep,
  readIssuedChain, retryDelayMs, transition,
} from './clmJobs';

export interface JobDevice { id: string; tenant: string; role: 'helper' | 'runner'; keySha256: string }

/** A refusal with the HTTP status the device should see. */
export class JobRefused extends Error {
  constructor(public status: number, message: string) { super(message); }
}

export const newJobId = () => `job_${crypto.randomBytes(10).toString('hex')}`;

const isoSeconds = (d: Date) => d.toISOString().replace(/\.\d{3}Z$/, 'Z');

export interface Leased {
  job: { job_id: string; binding_id: string; grant_id: string; grant_version: number; kind: string; step: string; trigger: string; lease_expires_at: string };
  data: { csr_pem?: string; certificate_pem?: string };
}

/**
 * Whether the grant a job points to may still be acted on: it must be the newest
 * version for the binding, not revoked, not expired, and signed by a key that is still
 * an active approver key. Returns the reason when it may not.
 */
const grantProblem = async (q: { query: typeof pool.query }, tenant: string, bindingId: string, version: number, now: Date): Promise<string | null> => {
  const r = await q.query(
    `SELECT g.version, g.revoked_at, g.expires_at, k.status AS key_status,
            (SELECT MAX(version) FROM clm_grants WHERE binding_id = $2) AS latest
       FROM clm_grants g LEFT JOIN clm_approver_keys k ON k.tenant_name = g.tenant_name AND k.key_id = g.approver_key_id
      WHERE g.tenant_name = $1 AND g.binding_id = $2 AND g.version = $3`, [tenant, bindingId, version]);
  if (!r.rows.length) return 'the grant is no longer on record';
  const g = r.rows[0];
  if (Number(g.latest) !== version) return `grant version ${version} was replaced by version ${g.latest}`;
  if (g.revoked_at) return 'the grant was revoked';
  if (new Date(g.expires_at).getTime() <= now.getTime()) return 'the grant has expired';
  if (g.key_status !== 'active') return 'the approver key that signed the grant is no longer active';
  return null;
};

/**
 * Leases the oldest job step this device may carry out, or returns null. A helper sees
 * only jobs of bindings that live on it; a runner sees only jobs whose grant names its
 * key. Two devices asking at once never get the same job.
 */
export const leaseNextJob = async (d: JobDevice, now = new Date()): Promise<Leased | null> => {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const c = await client.query(
      `SELECT j.*, b.paused FROM clm_jobs j
         JOIN clm_bindings b ON b.id = j.binding_id
         JOIN clm_grants g ON g.binding_id = j.binding_id AND g.version = j.grant_version
        WHERE j.tenant_name = $1 AND j.active
          AND (j.lease_expires_at IS NULL OR j.lease_expires_at <= $2)
          AND (j.not_before IS NULL OR j.not_before <= $2)
          AND (CASE WHEN j.state = 'RETRY_WAIT' THEN j.resume_state ELSE j.state END) = ANY($3)
          AND (($4 = 'helper' AND b.device_id = $5) OR ($4 = 'runner' AND $6 = ANY(g.runner_keys)))
        ORDER BY j.created_at, j.id LIMIT 10 FOR UPDATE OF j SKIP LOCKED`,
      [d.tenant, now, leasableStates(d.role), d.role, d.id, d.keySha256]);
    let leased: Leased | null = null;
    for (const j of c.rows) {
      const state: JobState = j.state === 'RETRY_WAIT' ? j.resume_state : j.state;
      const step = nextStep(state)!;
      const mid = midSwitch(state);
      const stop = async (to: JobState, code: string, message: string, event: string) => {
        await client.query(
          `UPDATE clm_jobs SET state = $2, resume_state = NULL, active = $3::boolean, error_code = $4, error_message = $5, lease_device_id = NULL,
                  lease_expires_at = NULL, not_before = NULL, updated_at = $6::timestamptz,
                  closed_at = CASE WHEN $3::boolean THEN NULL ELSE $6::timestamptz END WHERE id = $1`,
          [j.id, to, to === 'NEEDS_ATTENTION', code, message, now]);
        await appendClmEvent(client, d.tenant, { eventType: event, actor: 'system', jobId: j.id, details: { binding_id: j.binding_id, step, error_code: code, message } }, now);
      };
      // Once the helper has started switching certificates it must be allowed to finish
      // or roll back, whatever has changed since.
      if (!mid) {
        if (j.paused) continue;
        const problem = await grantProblem(client as any, d.tenant, j.binding_id, Number(j.grant_version), now);
        if (problem) { await stop('FAILED', 'grant_not_usable', problem, 'JOB_FAILED'); continue; }
      }
      if (Number(j.attempts) >= MAX_ATTEMPTS) {
        const message = `${step} was started ${j.attempts} times without a result`;
        if (mid) await stop('NEEDS_ATTENTION', 'too_many_attempts', message, 'JOB_NEEDS_ATTENTION');
        else await stop('FAILED', 'too_many_attempts', message, 'JOB_FAILED');
        continue;
      }
      const leaseExpires = new Date(Math.floor((now.getTime() + LEASE_MS) / 1000) * 1000);
      await client.query(
        `UPDATE clm_jobs SET state = $2, resume_state = NULL, attempts = attempts + 1, lease_device_id = $3, lease_expires_at = $4,
                not_before = NULL, updated_at = $5 WHERE id = $1`, [j.id, state, d.id, leaseExpires, now]);
      await appendClmEvent(client, d.tenant, { eventType: 'JOB_LEASED', actor: `device:${d.id}`, jobId: j.id,
        details: { binding_id: j.binding_id, step, attempt: Number(j.attempts) + 1 } }, now);
      leased = {
        job: { job_id: j.id, binding_id: j.binding_id, grant_id: j.grant_id, grant_version: Number(j.grant_version), kind: j.kind,
          step, trigger: j.trigger, lease_expires_at: isoSeconds(leaseExpires) },
        data: step === 'ORDER' ? { csr_pem: j.csr_pem } : step === 'DEPLOY' ? { certificate_pem: j.certificate_pem } : {},
      };
      break;
    }
    await client.query('COMMIT');
    return leased;
  } catch (err) {
    await client.query('ROLLBACK').catch(() => undefined);
    throw err;
  } finally {
    client.release();
  }
};

/**
 * Records the outcome of a step. Only the device that holds the lease may report, and
 * only for the step that is pending. Throws JobRefused otherwise.
 */
export const reportJobResult = async (d: JobDevice, jobId: string, input: ResultInput, now = new Date()): Promise<{ state: JobState; leaseExpiresAt: string | null }> => {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const r = await client.query(`SELECT * FROM clm_jobs WHERE id = $1 AND tenant_name = $2 FOR UPDATE`, [jobId, d.tenant]);
    const j = r.rows[0];
    // One answer whether the job does not exist, belongs to another device, or the lease ran out.
    if (!j || !j.active || j.lease_device_id !== d.id || !j.lease_expires_at || new Date(j.lease_expires_at).getTime() <= now.getTime()) {
      throw new JobRefused(409, 'This device does not hold a lease on that job.');
    }
    if (stepRole(input.step) !== d.role) throw new JobRefused(400, `${input.step} is not a ${d.role} step.`);
    let t;
    const set: Record<string, unknown> = {};
    const details: Record<string, unknown> = { binding_id: j.binding_id, step: input.step, outcome: input.outcome };
    let rejected: string | null = null;
    try {
      t = transition(j.state, input.step, input.outcome);
      if (input.outcome === 'done') {
        if (input.step === 'GENERATE_KEY_AND_CSR') {
          set.csr_pem = checkCsr(input.csrPem);
          details.csr_sha256 = crypto.createHash('sha256').update(String(set.csr_pem)).digest('hex');
        } else if (input.step === 'ORDER') {
          const cert = readIssuedChain(input.certificatePem, now);
          const g = await client.query(`SELECT body FROM clm_grants WHERE binding_id = $1 AND version = $2`, [j.binding_id, j.grant_version]);
          const grant: Grant = parseGrant(Buffer.from(g.rows[0].body, 'latin1'));
          const outside = namesOutsideGrant(cert.subjectAltName, grant.names);
          if (outside.length) rejected = `the issued certificate holds names the grant does not allow: ${outside.slice(0, 5).join(', ').replace(/[^\x20-\x7e]/g, ' ').slice(0, 200)}`;
          else Object.assign(set, { certificate_pem: cert.pem, cert_fingerprint: cert.fingerprintSha256, cert_serial: cert.serial, cert_not_after: cert.notAfter });
          Object.assign(details, { fingerprint_sha256: cert.fingerprintSha256, serial: cert.serial, not_after: cert.notAfter, key_algorithm: cert.keyAlgorithm });
        } else if (input.step === 'DEPLOY' || input.step === 'VERIFY') {
          // The helper says which certificate it put in place, or saw served. It must be the one issued for this job.
          if (!input.fingerprintSha256) throw new ClmError('fingerprint_sha256 of the certificate is required');
          if (input.fingerprintSha256 !== j.cert_fingerprint) throw new ClmError('the fingerprint is not that of the certificate issued for this job');
          details.fingerprint_sha256 = input.fingerprintSha256;
        }
      }
    } catch (e) {
      if (e instanceof ClmError) throw new JobRefused(400, `The result was refused: ${e.message}.`);
      throw e;
    }
    if (input.errorCode) details.error_code = input.errorCode;
    if (input.message) details.message = input.message;

    if (rejected) {
      // A certificate with names outside the grant is never passed on to the helper.
      await client.query(
        `UPDATE clm_jobs SET state = 'FAILED', active = false, error_code = 'certificate_not_as_granted', error_message = $2, lease_device_id = NULL,
                lease_expires_at = NULL, updated_at = $3::timestamptz, closed_at = $3::timestamptz WHERE id = $1`, [j.id, rejected, now]);
      await appendClmEvent(client, d.tenant, { eventType: 'CERT_REJECTED', actor: `device:${d.id}`, jobId: j.id, details: { ...details, message: rejected } }, now);
      await client.query('COMMIT');
      throw new JobRefused(422, `The result was refused: ${rejected}. The job has failed.`);
    }

    const leaseExpires = t.keepLease ? new Date(Math.floor((now.getTime() + LEASE_MS) / 1000) * 1000) : null;
    const notBefore = t.state === 'RETRY_WAIT' ? new Date(now.getTime() + retryDelayMs(Number(j.attempts), input.retryAfterSeconds)) : null;
    if (notBefore) details.retry_at = notBefore.toISOString();
    const failedLike = t.state !== j.state && input.outcome !== 'done' && input.outcome !== 'progress';
    await client.query(
      `UPDATE clm_jobs SET state = $2, resume_state = $3, active = $4::boolean, attempts = CASE WHEN $5::boolean THEN 0 WHEN $16::boolean THEN GREATEST(attempts - 1, 0) ELSE attempts END,
              lease_device_id = CASE WHEN $6::timestamptz IS NULL THEN NULL ELSE lease_device_id END, lease_expires_at = $6::timestamptz, not_before = $7,
              csr_pem = COALESCE($8, csr_pem), certificate_pem = COALESCE($9, certificate_pem), cert_fingerprint = COALESCE($10, cert_fingerprint),
              cert_serial = COALESCE($11, cert_serial), cert_not_after = COALESCE($12::timestamptz, cert_not_after),
              error_code = $13, error_message = $14, updated_at = $15::timestamptz, closed_at = CASE WHEN $4::boolean THEN NULL ELSE $15::timestamptz END
        WHERE id = $1`,
      [j.id, t.state, t.resumeState, t.active, t.resetAttempts, leaseExpires, notBefore,
        set.csr_pem ?? null, set.certificate_pem ?? null, set.cert_fingerprint ?? null, set.cert_serial ?? null, set.cert_not_after ?? null,
        failedLike ? (input.errorCode || input.outcome) : null, failedLike ? (input.message || null) : null, now,
        // A device that hands a step back did not try it, so the hand-back is not an attempt.
        input.outcome === 'released']);
    if (t.event) await appendClmEvent(client, d.tenant, { eventType: t.event, actor: `device:${d.id}`, jobId: j.id, details }, now);
    await client.query('COMMIT');
    return { state: t.state, leaseExpiresAt: leaseExpires ? isoSeconds(leaseExpires) : null };
  } catch (err) {
    await client.query('ROLLBACK').catch(() => undefined);
    throw err;
  } finally {
    client.release();
  }
};

export { grantProblem };
