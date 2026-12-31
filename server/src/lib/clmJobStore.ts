/**
 * CLM job queue: leasing a step to a device and recording what the device reports.
 * Every change and the event that records it are written in one transaction.
 */
import crypto from 'crypto';
import pool from '../config/db';
import { ClmError, Grant, SIGNED_ALG, SIGNED_TYPE, Signed, parseGrant, stepRole } from './clmAuthority';
import { appendClmEvent } from './clmEvents';
import { nextWindowOpen, readInstalledCert, windowOpen } from './clmSchedule';
import {
  JobState, LEASE_MS, MAX_ATTEMPTS, ResultInput, checkCsr, leasableStates, midSwitch, namesOutsideGrant, nextStep,
  readIssuedChain, retryDelayMs, transition, eventForKind,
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
  data: { csr_pem?: string; certificate_pem?: string; replaces_certificate_pem?: string; emergency_order?: Signed };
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
      `SELECT j.*, b.paused, b.installed_cert_pem, g.body AS grant_body,
              e.body AS order_body, e.signature AS order_signature, e.approver_key_id AS order_key_id FROM clm_jobs j
         JOIN clm_bindings b ON b.id = j.binding_id
         JOIN clm_grants g ON g.binding_id = j.binding_id AND g.version = j.grant_version
         LEFT JOIN clm_emergency_orders e ON e.id = j.emergency_order_id AND e.tenant_name = j.tenant_name
        WHERE j.tenant_name = $1 AND j.active
          AND (j.lease_expires_at IS NULL OR j.lease_expires_at <= $2)
          AND (j.not_before IS NULL OR j.not_before <= $2)
          AND (NOT b.paused OR j.state IN ('DEPLOYED', 'VERIFIED'))
          AND (CASE WHEN j.state = 'RETRY_WAIT' THEN j.resume_state ELSE j.state END) = ANY($3)
          AND (($4 = 'helper' AND b.device_id = $5) OR ($4 = 'runner' AND $6 = ANY(g.runner_keys)))
        ORDER BY (j.emergency_order_id IS NULL), j.created_at, j.id LIMIT 10 FOR UPDATE OF j SKIP LOCKED`,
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
      // A job the approver's emergency order started does not wait for a window. The
      // helper skips its own window check only after it has verified that order.
      if (state === 'ISSUED' && !j.emergency_order_id) {
        // The install step starts only inside a maintenance window of the grant. Outside one
        // the job is set aside until the next window opens, so it does not hold up others.
        let windows;
        try { windows = parseGrant(Buffer.from(j.grant_body, 'latin1')).windows; } catch {
          await stop('FAILED', 'grant_not_usable', 'the stored grant cannot be read', 'JOB_FAILED');
          continue;
        }
        if (!windowOpen(windows, now)) {
          await client.query(`UPDATE clm_jobs SET not_before = $2, updated_at = $3 WHERE id = $1`, [j.id, nextWindowOpen(windows, now), now]);
          continue;
        }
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
        details: { binding_id: j.binding_id, step, attempt: Number(j.attempts) + 1, ...(j.kind === 'key_exchange' ? { kind: j.kind } : {}) } }, now);
      // With renewal information on, the runner tells the authority which certificate
      // the order replaces. The certificate is public; a grant that cannot be read was
      // already refused above or is refused by the runner.
      let replaces: string | undefined;
      if (step === 'ORDER' && j.installed_cert_pem) {
        try { if (parseGrant(Buffer.from(j.grant_body, 'latin1')).renewal.useAri) replaces = j.installed_cert_pem; } catch { /* no link */ }
      }
      const orderOf: { emergency_order?: Signed } = j.order_body
        ? { emergency_order: { type: SIGNED_TYPE, alg: SIGNED_ALG, key_id: j.order_key_id, body: Buffer.from(j.order_body, 'latin1').toString('base64'), signature: j.order_signature } }
        : {};
      leased = {
        job: { job_id: j.id, binding_id: j.binding_id, grant_id: j.grant_id, grant_version: Number(j.grant_version), kind: j.kind,
          step, trigger: j.trigger, lease_expires_at: isoSeconds(leaseExpires) },
        // A key exchange job carries nothing: the helper has the setting in its grant.
        data: j.kind === 'key_exchange' ? {} : {
          ...(step === 'ORDER' ? { csr_pem: j.csr_pem, ...(replaces ? { replaces_certificate_pem: replaces } : {}) } : step === 'DEPLOY' ? { certificate_pem: j.certificate_pem } : {}),
          ...orderOf,
        },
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
    const details: Record<string, unknown> = { binding_id: j.binding_id, step: input.step, outcome: input.outcome, ...(j.kind === 'key_exchange' ? { kind: j.kind } : {}) };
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
        } else if (j.kind === 'key_exchange') {
          // The helper says which hybrid group it set, or saw the listener negotiate. No
          // certificate is part of this job.
          if (input.csrPem || input.certificatePem || input.fingerprintSha256) throw new ClmError('a key exchange job carries no certificate');
          if (input.step !== 'CLEANUP' && !input.keyExchangeGroup) throw new ClmError('key_exchange_group is required');
          if (input.keyExchangeGroup) details.key_exchange_group = input.keyExchangeGroup;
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
    if (input.step === 'VERIFY' && input.outcome === 'done' && j.certificate_pem) {
      // The service presents the new certificate, so the next renewal is counted from it.
      try {
        const c = readInstalledCert(j.certificate_pem);
        await client.query(
          `UPDATE clm_bindings SET installed_fingerprint = $2, installed_serial = $3, installed_not_before = $4, installed_not_after = $5, installed_reported_at = $6, installed_cert_pem = $7 WHERE id = $1`,
          [j.binding_id, c.fingerprintSha256, c.serial, c.notBefore, c.notAfter, now, c.pem]);
      } catch (e) { if (!(e instanceof ClmError)) throw e; }
    }
    if (t.event) await appendClmEvent(client, d.tenant, { eventType: eventForKind(j.kind, t.event), actor: `device:${d.id}`, jobId: j.id, details }, now);
    await client.query('COMMIT');
    return { state: t.state, leaseExpiresAt: leaseExpires ? isoSeconds(leaseExpires) : null };
  } catch (err) {
    await client.query('ROLLBACK').catch(() => undefined);
    throw err;
  } finally {
    client.release();
  }
};

/**
 * Starts a renewal of a binding under its newest grant, or says why it may not start.
 * A renewal started by hand and one started by the scheduler pass the same checks. The
 * caller holds the transaction.
 */
export const startJob = async (
  client: { query: typeof pool.query }, tenant: string, bindingId: string,
  by: { trigger: 'manual' | 'expiry' | 'ari' | 'emergency'; createdBy: string; actor: string;
    /** Set with the trigger "emergency": the stored order, already verified. */
    emergency?: { orderId: string; reason: string; useBackupCa: boolean; grantId: string; grantVersion: number } }, now: Date,
): Promise<{ job: any } | { refusal: [number, string] }> => {
  const urgent = by.trigger === 'emergency' ? by.emergency : undefined;
  if (by.trigger === 'emergency' && !urgent) throw new Error('an emergency job needs its order');
  const no = (status: number, message: string) => ({ refusal: [status, message] as [number, string] });
  const b = await client.query(
    `SELECT b.paused, d.status AS device_status FROM clm_bindings b JOIN clm_devices d ON d.id = b.device_id WHERE b.tenant_name = $1 AND b.id = $2 FOR UPDATE OF b`,
    [tenant, bindingId]);
  if (!b.rows.length) return no(404, 'No binding with that ID.');
  if (b.rows[0].paused) return no(409, 'This binding is paused. Resume it before starting a renewal.');
  if (b.rows[0].device_status !== 'active') return no(409, 'The helper device of this binding is revoked.');
  const g = await client.query(`SELECT * FROM clm_grants WHERE binding_id = $1 ORDER BY version DESC LIMIT 1`, [bindingId]);
  if (!g.rows.length) return no(409, 'This binding has no grant yet. The approver must sign one first.');
  const problem = await grantProblem(client, tenant, bindingId, Number(g.rows[0].version), now);
  let grant: Grant;
  try { grant = parseGrant(Buffer.from(g.rows[0].body, 'latin1')); } catch (e) {
    if (e instanceof ClmError) return no(409, `Nothing can start: the stored grant cannot be read (${e.message}).`);
    throw e;
  }
  const kex = grant.kind === 'key_exchange';
  const what = kex ? 'A key exchange change' : urgent ? 'An emergency rotation' : 'A renewal';
  if (problem) return no(409, `${what} cannot start: ${problem}.`);
  if (urgent) {
    if (kex) return no(409, 'An emergency order replaces certificates. This binding has a key exchange grant.');
    // The approver signed against one grant. A newer or an older one is not what was approved.
    if (urgent.grantId !== g.rows[0].grant_id || urgent.grantVersion !== Number(g.rows[0].version)) {
      return no(409, `The order was signed against grant ${urgent.grantId} version ${urgent.grantVersion}, but ${g.rows[0].grant_id} version ${g.rows[0].version} is the newest for this binding.`);
    }
    if (urgent.useBackupCa && !grant.ca.backupConnector) return no(409, 'The order asks for the backup certificate authority, and the grant of this binding names none.');
  }
  // A key exchange change is the approver's decision for one listener. It is started by
  // a person, never on a schedule, and needs no runner: nothing is ordered from a CA.
  if (kex && by.trigger !== 'manual') return no(409, 'A key exchange change is started by hand.');
  if (!kex) {
    const runners = await client.query(
      `SELECT 1 FROM clm_devices WHERE tenant_name = $1 AND role = 'runner' AND status = 'active' AND key_sha256 = ANY($2) LIMIT 1`, [tenant, grant.runnerKeySha256]);
    if (!runners.rows.length) return no(409, 'A renewal cannot start: none of the runners named in the grant is active.');
  }
  // The approver set how many orders a week this binding may place. An emergency order
  // is the approver's own decision to go past that, and its jobs are not counted
  // against the renewals that follow.
  if (!urgent) {
    const recent = await client.query(
      `SELECT COUNT(*)::int AS n FROM clm_jobs WHERE binding_id = $1 AND created_at > $2::timestamptz - interval '7 days' AND state <> 'CANCELLED' AND emergency_order_id IS NULL`, [bindingId, now]);
    if (recent.rows[0].n >= grant.renewal.maxOrdersPerSevenDays) {
      return no(429, `${what} cannot start: the grant allows ${grant.renewal.maxOrdersPerSevenDays} in 7 days, and ${recent.rows[0].n} were started.`);
    }
  }
  const active = await client.query(`SELECT id, state, resume_state, emergency_order_id FROM clm_jobs WHERE binding_id = $1 AND active FOR UPDATE`, [bindingId]);
  if (active.rows.length) {
    const a = active.rows[0];
    const at: JobState = a.state === 'RETRY_WAIT' ? a.resume_state : a.state;
    if (!urgent) return no(409, `This binding already has a ${kex ? 'change' : 'renewal'} in progress (${a.id}).`);
    if (a.emergency_order_id) return no(409, `This binding already has an emergency rotation in progress (${a.id}, order ${a.emergency_order_id}).`);
    // An ordinary renewal gives way, unless the helper is switching certificates on
    // the host right now, or a job stopped for a person to look at the host.
    if (midSwitch(at) || midSwitch(a.state)) return no(409, `The helper is switching certificates for job ${a.id} right now. Upload the order again when that job has finished.`);
    if (a.state === 'NEEDS_ATTENTION') return no(409, `Job ${a.id} stopped and needs a person to look at the host. Close that job first, then upload the order again.`);
    await client.query(
      `UPDATE clm_jobs SET state = 'CANCELLED', resume_state = NULL, active = false, lease_device_id = NULL, lease_expires_at = NULL, not_before = NULL,
              error_code = 'superseded_by_emergency', error_message = $2, updated_at = $3::timestamptz, closed_at = $3::timestamptz WHERE id = $1`,
      [a.id, `cancelled for emergency order ${urgent.orderId}`, now]);
    await appendClmEvent(client as any, tenant, { eventType: 'JOB_CANCELLED', actor: by.actor, jobId: a.id,
      details: { binding_id: bindingId, from_state: a.state, emergency_order_id: urgent.orderId } }, now);
  }
  const id = newJobId();
  const row = await client.query(
    `INSERT INTO clm_jobs (id, tenant_name, binding_id, grant_id, grant_version, trigger, created_by, created_at, updated_at, kind, state, emergency_order_id)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8::timestamptz, $8::timestamptz, $9, $10, $11) RETURNING *`,
    // A key exchange job has no key to create and no certificate to order. It starts at
    // the step on the host, which waits for a maintenance window like any install.
    [id, tenant, bindingId, g.rows[0].grant_id, g.rows[0].version, by.trigger, by.createdBy, now, grant.kind, kex ? 'ISSUED' : 'SCHEDULED', urgent ? urgent.orderId : null]);
  await appendClmEvent(client as any, tenant, { eventType: 'JOB_SCHEDULED', actor: by.actor, jobId: id,
    details: { binding_id: bindingId, grant_id: g.rows[0].grant_id, grant_version: Number(g.rows[0].version), trigger: by.trigger,
      ...(urgent ? { emergency_order_id: urgent.orderId, reason: urgent.reason, backup_ca: urgent.useBackupCa } : {}),
      ...(kex ? { kind: grant.kind, profile: grant.kex!.profile, classical_clients: grant.kex!.classicalClients } : {}) } }, now);
  return { job: row.rows[0] };
};

export { grantProblem };
