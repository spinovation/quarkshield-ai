/**
 * Emergency rotation orders.
 *
 * The approver signs one order that names the bindings whose certificates must be
 * replaced now. The server checks it, stores it and starts one job for each binding.
 * Those jobs skip the maintenance windows and the weekly order limit of the grant. The
 * server cannot give a job that standing by itself: every device checks the same signed
 * bytes against the approver key it pinned at enrollment, and refuses an emergency job
 * that comes without an order naming its binding and its grant.
 *
 * An order is taken whole or not at all. If one binding cannot start, nothing starts,
 * and the answer says why for each binding.
 */
import pool from '../config/db';
import { ClmError, Emergency, Signed, checkEmergencyTime, parsePublicKey, parseSigned, verifyEmergency } from './clmAuthority';
import { appendClmEvent } from './clmEvents';
import { startJob } from './clmJobStore';

/** A refusal with the HTTP status the caller should see. */
export class EmergencyRefused extends Error {
  constructor(public status: number, message: string, public problems: { bindingId: string; reason: string }[] = []) { super(message); }
}

const jobOf = (j: any) => ({
  id: j.id, bindingId: j.binding_id, state: j.state, inProgress: j.active,
  certificate: j.cert_fingerprint ? { fingerprintSha256: j.cert_fingerprint, serial: j.cert_serial, notAfter: j.cert_not_after } : null,
  errorCode: j.error_code, errorMessage: j.error_message, updatedAt: j.updated_at, closedAt: j.closed_at,
});

export const emergencyView = (r: any, jobs: any[]) => ({
  id: r.id, reason: r.reason, useBackupCa: r.use_backup_ca, bindingCount: r.binding_count, approverKeyId: r.approver_key_id,
  expiresAt: r.expires_at, createdBy: r.created_by, createdAt: r.created_at,
  jobs: jobs.filter(j => j.emergency_order_id === r.id).map(jobOf),
});

/** The tenant's orders, newest first, each with the jobs it started. */
export const listEmergencyOrders = async (tenant: string) => {
  const o = await pool.query(`SELECT * FROM clm_emergency_orders WHERE tenant_name = $1 ORDER BY created_at DESC, id LIMIT 100`, [tenant]);
  if (!o.rows.length) return [];
  const j = await pool.query(
    `SELECT * FROM clm_jobs WHERE tenant_name = $1 AND emergency_order_id = ANY($2) ORDER BY binding_id, created_at`, [tenant, o.rows.map(r => r.id)]);
  return o.rows.map(r => emergencyView(r, j.rows));
};

/**
 * Checks an order uploaded in the console, stores it and starts its jobs. Throws
 * EmergencyRefused with the reason when the order may not be taken.
 */
export const storeEmergency = async (tenant: string, input: unknown, by: { email: string; actor: string }, now = new Date()) => {
  const client = await pool.connect();
  try {
    let signed: Signed;
    let order: Emergency;
    try {
      signed = parseSigned(input);
      const k = await client.query(`SELECT public_key FROM clm_approver_keys WHERE tenant_name = $1 AND key_id = $2 AND status = 'active'`, [tenant, signed.key_id]);
      if (!k.rows.length) throw new ClmError('it is not signed by an active approver key of this tenant');
      order = verifyEmergency(signed, parsePublicKey(k.rows[0].public_key));
      if (order.tenant !== tenant) throw new ClmError(`it is for tenant "${order.tenant}", not "${tenant}"`);
    } catch (e) {
      if (e instanceof ClmError) throw new EmergencyRefused(400, `The emergency order was refused: ${e.message}.`);
      throw e;
    }

    await client.query('BEGIN');
    // One upload of an order at a time, so a second upload sees the first.
    await client.query(`SELECT pg_advisory_xact_lock(hashtext($1))`, [`clm_emergency:${order.orderId}`]);
    const same = await client.query(`SELECT * FROM clm_emergency_orders WHERE id = $1`, [order.orderId]);
    if (same.rows.length) {
      const row = same.rows[0];
      if (row.tenant_name !== tenant || row.body_sha256 !== order.bodySha256) throw new EmergencyRefused(409, 'The emergency order was refused: a different order already uses this order ID.');
      const jobs = await client.query(`SELECT * FROM clm_jobs WHERE tenant_name = $1 AND emergency_order_id = $2 ORDER BY binding_id, created_at`, [tenant, row.id]);
      await client.query('ROLLBACK');
      return { order: emergencyView(row, jobs.rows), alreadyOnRecord: true };
    }
    // Checked after the look-up, so sending a stored order again still answers with its record.
    try { checkEmergencyTime(order, now); } catch (e) {
      if (e instanceof ClmError) throw new EmergencyRefused(400, `The emergency order was refused: ${e.message}.`);
      throw e;
    }

    const row = await client.query(
      `INSERT INTO clm_emergency_orders (id, tenant_name, body, body_sha256, signature, approver_key_id, reason, use_backup_ca, binding_count, expires_at, created_by, created_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) RETURNING *`,
      [order.orderId, tenant, Buffer.from(signed.body, 'base64').toString('latin1'), order.bodySha256, signed.signature, signed.key_id,
        order.reason, order.useBackupCa, order.bindings.length, order.expiresAt, by.email, now]);
    await appendClmEvent(client, tenant, { eventType: 'EMERGENCY_ORDERED', actor: by.actor, details: {
      order_id: order.orderId, reason: order.reason, use_backup_ca: order.useBackupCa, binding_ids: order.bindings.map(b => b.bindingId).sort(),
      body_sha256: order.bodySha256, approver_key_id: signed.key_id, expires_at: order.expiresAt.toISOString() } }, now);

    // In one fixed order, so two orders that share bindings cannot wait on each other.
    const jobs: any[] = [];
    const problems: { bindingId: string; reason: string }[] = [];
    let status = 409;
    for (const b of [...order.bindings].sort((x, y) => (x.bindingId < y.bindingId ? -1 : 1))) {
      const started = await startJob(client as any, tenant, b.bindingId, { trigger: 'emergency', createdBy: by.email, actor: by.actor,
        emergency: { orderId: order.orderId, reason: order.reason, useBackupCa: order.useBackupCa, grantId: b.grantId, grantVersion: b.grantVersion } }, now);
      if ('refusal' in started) {
        if (started.refusal[0] === 404) status = 400;
        problems.push({ bindingId: b.bindingId, reason: started.refusal[0] === 404 ? 'This tenant has no binding with that ID.' : started.refusal[1] });
      } else jobs.push(started.job);
    }
    if (problems.length) {
      const first = `${problems[0].bindingId}: ${problems[0].reason}`;
      throw new EmergencyRefused(status, `The emergency order was refused, and nothing was started. ${problems.length === 1 ? first : `${problems.length} of its ${order.bindings.length} bindings cannot start. The first: ${first}`}`, problems);
    }
    await client.query('COMMIT');
    return { order: emergencyView(row.rows[0], jobs), alreadyOnRecord: false };
  } catch (err) {
    await client.query('ROLLBACK').catch(() => undefined);
    throw err;
  } finally {
    client.release();
  }
};
