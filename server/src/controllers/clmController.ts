import { Request, Response } from 'express';
import pool from '../config/db';
import { canAccessTenant, isSuperRole } from '../middleware/auth';
import { getEffectiveTenant } from './fleetController';
import { auditSupportEvent } from '../lib/supportAccess';
import { ClmError, parseSigned, verifyApproverKey } from '../lib/clmAuthority';
import { appendClmEvent, exportClmEvents, recentClmEvents } from '../lib/clmEvents';

/**
 * Certificate lifecycle automation: approver keys and the audit log.
 *
 * An approver key is the tenant's own signing key. Its private half never reaches
 * QuarkShield. Registering the public half lets the server check uploaded grants and
 * enrollments. Devices do not trust this list: they pin the key at enrollment.
 */

/** One approver for pilots, a second for production (design decision D3). */
export const MAX_ACTIVE_APPROVER_KEYS = 2;
/** A statement must be recent, so an old copy cannot be used to register a key again. */
const STATEMENT_MAX_AGE_MS = 7 * 24 * 3600 * 1000;
const STATEMENT_MAX_AHEAD_MS = 10 * 60 * 1000;

export const tenantOf = (req: Request, res: Response): string | null => {
  const tenant = getEffectiveTenant(req);
  if (!tenant || !canAccessTenant(req, tenant)) {
    res.status(403).json({ error: 'Tenant could not be resolved.' });
    return null;
  }
  return tenant;
};

// Platform staff may look, with support access, but never change who can approve.
export const refusePlatformRole = (req: Request, res: Response): boolean => {
  if (!isSuperRole(req.user?.role)) return false;
  res.status(403).json({ error: 'Platform staff cannot change certificate automation for a customer. A tenant administrator must do this.' });
  return true;
};

export const actorOf = (req: Request) => `user:${req.user?.email || 'unknown'}`;

const keyView = (r: any) => ({
  keyId: r.key_id, label: r.label, status: r.status, publicKey: r.public_key,
  registeredBy: r.registered_by, createdAt: r.created_at, revokedAt: r.revoked_at, revokedBy: r.revoked_by,
});

// GET /api/clm/approver-keys
export const listApproverKeys = async (req: Request, res: Response) => {
  try {
    const tenant = tenantOf(req, res);
    if (!tenant) return;
    const r = await pool.query(`SELECT * FROM clm_approver_keys WHERE tenant_name = $1 ORDER BY created_at`, [tenant]);
    res.json({ tenant, maxActive: MAX_ACTIVE_APPROVER_KEYS, keys: r.rows.map(keyView) });
  } catch (err) {
    console.error('Error listing CLM approver keys:', err);
    res.status(500).json({ error: 'Could not load the approver keys.' });
  }
};

// POST /api/clm/approver-keys  { statement }  — output of `quarkshield-approver register`
export const registerApproverKey = async (req: Request, res: Response) => {
  if (refusePlatformRole(req, res)) return;
  const tenant = tenantOf(req, res);
  if (!tenant) return;

  let stmt: ReturnType<typeof verifyApproverKey>;
  let statementText: string;
  try {
    const signed = parseSigned(req.body?.statement);
    stmt = verifyApproverKey(signed);
    statementText = JSON.stringify(signed);
  } catch (e) {
    if (e instanceof ClmError) return res.status(400).json({ error: `The statement was refused: ${e.message}.` });
    console.error('Error reading CLM approver key statement:', e);
    return res.status(500).json({ error: 'Could not read the statement.' });
  }
  if (stmt.tenant !== tenant) {
    return res.status(400).json({ error: `The statement is for tenant "${stmt.tenant}", not "${tenant}". Run the register command again with --tenant ${tenant}.` });
  }
  const age = Date.now() - stmt.createdAt.getTime();
  if (age > STATEMENT_MAX_AGE_MS || age < -STATEMENT_MAX_AHEAD_MS) {
    return res.status(400).json({ error: 'The statement is more than 7 days old, or dated in the future. Run the register command again.' });
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    // Serialises registrations for the tenant, so the limit below cannot be raced.
    await client.query(`SELECT pg_advisory_xact_lock(hashtext($1))`, [`clm_approver_keys:${tenant}`]);
    const existing = await client.query(`SELECT key_id, status FROM clm_approver_keys WHERE tenant_name = $1`, [tenant]);
    const same = existing.rows.find(r => r.key_id === stmt.keyId);
    if (same) {
      await client.query('ROLLBACK');
      return res.status(409).json({
        error: same.status === 'revoked'
          ? 'This key was revoked and cannot be registered again. Create a new key.'
          : 'This key is already registered.',
      });
    }
    if (existing.rows.filter(r => r.status === 'active').length >= MAX_ACTIVE_APPROVER_KEYS) {
      await client.query('ROLLBACK');
      return res.status(409).json({ error: `A tenant can have ${MAX_ACTIVE_APPROVER_KEYS} active approver keys. Revoke one first.` });
    }
    const ins = await client.query(
      `INSERT INTO clm_approver_keys (tenant_name, key_id, public_key, label, statement, registered_by)
       VALUES ($1, $2, $3, $4, $5, $6) RETURNING *`,
      [tenant, stmt.keyId, stmt.publicKey, stmt.label, statementText, req.user?.email || 'unknown']);
    await appendClmEvent(client, tenant, {
      eventType: 'APPROVER_KEY_REGISTERED', actor: actorOf(req), details: { key_id: stmt.keyId, label: stmt.label },
    });
    await client.query('COMMIT');
    await auditSupportEvent('CLM_APPROVER_KEY_REGISTERED', req.user?.email || 'unknown', `tenant=${tenant} key_id=${stmt.keyId}`, req.ip);
    res.status(201).json({ tenant, key: keyView(ins.rows[0]) });
  } catch (err) {
    await client.query('ROLLBACK').catch(() => undefined);
    console.error('Error registering CLM approver key:', err);
    res.status(500).json({ error: 'Could not register the approver key.' });
  } finally {
    client.release();
  }
};

// DELETE /api/clm/approver-keys/:keyId — revokes. The row is kept so the key cannot return.
export const revokeApproverKey = async (req: Request, res: Response) => {
  if (refusePlatformRole(req, res)) return;
  const tenant = tenantOf(req, res);
  if (!tenant) return;
  const keyIdParam = String(req.params.keyId || '');
  if (!/^[0-9a-f]{64}$/.test(keyIdParam)) return res.status(400).json({ error: 'Not a key ID.' });

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const upd = await client.query(
      `UPDATE clm_approver_keys SET status = 'revoked', revoked_at = now(), revoked_by = $3
       WHERE tenant_name = $1 AND key_id = $2 AND status = 'active' RETURNING *`,
      [tenant, keyIdParam, req.user?.email || 'unknown']);
    if (!upd.rows.length) {
      await client.query('ROLLBACK');
      return res.status(404).json({ error: 'No active approver key with that ID.' });
    }
    await appendClmEvent(client, tenant, { eventType: 'APPROVER_KEY_REVOKED', actor: actorOf(req), details: { key_id: keyIdParam } });
    await client.query('COMMIT');
    await auditSupportEvent('CLM_APPROVER_KEY_REVOKED', req.user?.email || 'unknown', `tenant=${tenant} key_id=${keyIdParam}`, req.ip);
    res.json({ tenant, key: keyView(upd.rows[0]) });
  } catch (err) {
    await client.query('ROLLBACK').catch(() => undefined);
    console.error('Error revoking CLM approver key:', err);
    res.status(500).json({ error: 'Could not revoke the approver key.' });
  } finally {
    client.release();
  }
};

// GET /api/clm/audit/export — the tenant's hash-chained event log, for admins and auditors.
export const exportClmAudit = async (req: Request, res: Response) => {
  try {
    const tenant = tenantOf(req, res);
    if (!tenant) return;
    const role = req.user?.role || '';
    if (!isSuperRole(role) && !['admin', 'owner', 'auditor'].includes(role)) {
      return res.status(403).json({ error: 'Only a tenant administrator or auditor can export the audit log.' });
    }
    const out = await exportClmEvents(tenant);
    await auditSupportEvent('CLM_AUDIT_EXPORTED', req.user?.email || 'unknown', `tenant=${tenant} events=${out.count}`, req.ip);
    res.setHeader('Content-Disposition', `attachment; filename="clm-audit-${tenant}.json"`);
    res.json(out);
  } catch (err) {
    console.error('Error exporting CLM audit log:', err);
    res.status(500).json({ error: 'Could not export the audit log.' });
  }
};

// GET /api/clm/activity — the latest events, newest first, for the console's activity list.
// Any tenant user who may read certificate automation may read this; the full hash-chained
// log stays behind the export, which needs an administrator or auditor.
export const listClmActivity = async (req: Request, res: Response) => {
  try {
    const tenant = tenantOf(req, res);
    if (!tenant) return;
    res.json({ tenant, events: await recentClmEvents(tenant, Number(req.query.limit) || 100) });
  } catch (err) {
    console.error('Error listing CLM activity:', err);
    res.status(500).json({ error: 'Could not load the activity.' });
  }
};
