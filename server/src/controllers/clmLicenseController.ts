import { Request, Response } from 'express';
import pool from '../config/db';
import { auditSupportEvent } from '../lib/supportAccess';
import { appendClmEvent } from '../lib/clmEvents';
import {
  CLM_PLANS, PLAN_DEFAULTS, LicenseInputError, ClmLicense,
  getClmLicense, licenseFromRow, parseLicenseInput, clmUsage, licenseProblem,
} from '../lib/clmLicense';
import { tenantOf } from './clmController';

/**
 * The CLM license workflow.
 *
 * Platform administrators grant, change, suspend, resume and withdraw a tenant's CLM
 * license. A tenant reads its own. Every change is written to the tenant's own CLM
 * audit log, so the customer sees in its export who changed its license and when.
 *
 * A license lets the console accept CLM work. It gives platform staff no part in the
 * work itself: they still cannot register approver keys, upload grants or start jobs.
 */

const view = (l: ClmLicense, usage?: { bindings: number; devices: number; pendingCodes: number }) => ({
  tenant: l.tenant, state: l.state, plan: l.plan,
  maxBindings: l.maxBindings, maxDevices: l.maxDevices,
  startsAt: l.startsAt, expiresAt: l.expiresAt, note: l.note,
  grantedBy: l.grantedBy, grantedAt: l.grantedAt, updatedBy: l.updatedBy, updatedAt: l.updatedAt,
  ...(usage ? { usage } : {}),
});

const platformActor = (req: Request) => `platform:${req.user?.email || 'unknown'}`;

/** The client's name as the CLM tables spell it (lowercase), or null if there is no such client. */
const clientTenant = async (name: string): Promise<string | null> => {
  const r = await pool.query(
    `SELECT name FROM admin_clients
      WHERE LOWER(name) = LOWER($1) OR LOWER(REPLACE(name,'-','')) = LOWER(REPLACE($1,'-','')) OR id::text = $1
      ORDER BY (LOWER(name) = LOWER($1)) DESC LIMIT 1`, [name]);
  return r.rows.length ? String(r.rows[0].name).toLowerCase().trim() : null;
};

// GET /api/clm/license — the signed-in tenant's own license, also when it has none.
export const getOwnClmLicense = async (req: Request, res: Response) => {
  try {
    const tenant = tenantOf(req, res);
    if (!tenant) return;
    const lic = await getClmLicense(tenant);
    res.json({ ...view(lic, lic.state === 'none' ? undefined : await clmUsage(tenant)), message: licenseProblem(lic) });
  } catch (err) {
    console.error('Error reading the CLM license:', err);
    res.status(500).json({ error: 'Could not load the license.' });
  }
};

// GET /api/admin/clm/licenses — every tenant's CLM license, with how much is in use.
export const listClmLicenses = async (_req: Request, res: Response) => {
  try {
    const now = new Date();
    const r = await pool.query(
      `SELECT l.*,
         (SELECT COUNT(*) FROM clm_bindings b WHERE b.tenant_name = l.tenant_name)::int AS bindings,
         (SELECT COUNT(*) FROM clm_devices d WHERE d.tenant_name = l.tenant_name AND d.status = 'active')::int AS devices,
         (SELECT COUNT(*) FROM clm_enroll_codes c WHERE c.tenant_name = l.tenant_name AND c.used_at IS NULL AND c.expires_at > now())::int AS pending_codes
       FROM clm_licenses l ORDER BY l.tenant_name`);
    res.json({
      plans: CLM_PLANS, defaults: PLAN_DEFAULTS,
      licenses: r.rows.map(row => view(licenseFromRow(row.tenant_name, row, now), { bindings: row.bindings, devices: row.devices, pendingCodes: row.pending_codes })),
    });
  } catch (err) {
    console.error('Error listing CLM licenses:', err);
    res.status(500).json({ error: 'Could not load the licenses.' });
  }
};

// PUT /api/admin/clients/:name/clm-license  { plan, maxBindings?, maxDevices?, expiresAt?, note? }
// Grants a license, or changes one. A suspended or withdrawn license becomes active again.
export const putClmLicense = async (req: Request, res: Response) => {
  const tenant = await clientTenant(String(req.params.name || '')).catch(() => null);
  if (!tenant) return res.status(404).json({ error: 'Client not found.' });
  const actor = platformActor(req);
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const now = new Date();
    const cur = await client.query(`SELECT * FROM clm_licenses WHERE tenant_name = $1 FOR UPDATE`, [tenant]);
    const before = licenseFromRow(tenant, cur.rows[0], now);
    let input;
    try { input = parseLicenseInput(req.body, before, now); } catch (e) {
      await client.query('ROLLBACK');
      if (e instanceof LicenseInputError) return res.status(400).json({ error: e.message });
      throw e;
    }
    // Making a license smaller than what is in use is allowed: nothing is removed, and
    // nothing new can be added until use is back under the limit.
    const usage = await clmUsage(tenant, client);
    const email = req.user?.email || 'unknown';
    const r = await client.query(
      `INSERT INTO clm_licenses (tenant_name, plan, status, max_bindings, max_devices, starts_at, expires_at, note, granted_by, granted_at, updated_by, updated_at)
       VALUES ($1, $2, 'active', $3, $4, $7::timestamptz, $5::timestamptz, $6, $8, $7::timestamptz, $8, $7::timestamptz)
       ON CONFLICT (tenant_name) DO UPDATE SET plan = EXCLUDED.plan, status = 'active', max_bindings = EXCLUDED.max_bindings,
         max_devices = EXCLUDED.max_devices, expires_at = EXCLUDED.expires_at, note = EXCLUDED.note,
         updated_by = EXCLUDED.updated_by, updated_at = EXCLUDED.updated_at
       RETURNING *`,
      [tenant, input.plan, input.maxBindings, input.maxDevices, input.expiresAt.toISOString(), input.note, now.toISOString(), email]);
    await appendClmEvent(client, tenant, {
      eventType: before.state === 'none' ? 'LICENSE_GRANTED' : 'LICENSE_CHANGED', actor,
      details: {
        plan: input.plan, max_bindings: input.maxBindings, max_devices: input.maxDevices, expires_at: input.expiresAt.toISOString(),
        ...(before.state === 'none' ? {} : { was: { state: before.state, plan: before.plan, max_bindings: before.maxBindings, max_devices: before.maxDevices, expires_at: before.expiresAt ? new Date(before.expiresAt).toISOString() : '' } }),
      },
    }, now);
    await client.query('COMMIT');
    await auditSupportEvent('CLM_LICENSE_SET', email, `tenant=${tenant} plan=${input.plan} bindings=${input.maxBindings} devices=${input.maxDevices} expires=${input.expiresAt.toISOString()}`, req.ip);
    const after = licenseFromRow(tenant, r.rows[0], now);
    res.status(before.state === 'none' ? 201 : 200).json({
      ...view(after, usage),
      overLimit: usage.bindings > after.maxBindings || usage.devices > after.maxDevices,
    });
  } catch (err) {
    await client.query('ROLLBACK').catch(() => undefined);
    console.error('Error setting a CLM license:', err);
    res.status(500).json({ error: 'Could not save the license.' });
  } finally {
    client.release();
  }
};

const ACTIONS: Record<string, { status: string; event: string; from: string[] }> = {
  suspend: { status: 'suspended', event: 'LICENSE_SUSPENDED', from: ['active'] },
  resume: { status: 'active', event: 'LICENSE_RESUMED', from: ['suspended'] },
  revoke: { status: 'revoked', event: 'LICENSE_REVOKED', from: ['active', 'suspended'] },
};

// POST /api/admin/clients/:name/clm-license/:action  { reason }  — suspend | resume | revoke
// A withdrawn license comes back only through a new grant (PUT).
export const changeClmLicenseStatus = async (req: Request, res: Response) => {
  const action = ACTIONS[String(req.params.action || '')];
  if (!action) return res.status(400).json({ error: 'Choose an action: suspend, resume or revoke.' });
  const reason = typeof req.body?.reason === 'string' ? req.body.reason.trim() : '';
  if (reason.length < 3 || reason.length > 300) return res.status(400).json({ error: 'Give a reason of 3 to 300 characters. The customer sees it in its audit log.' });
  const tenant = await clientTenant(String(req.params.name || '')).catch(() => null);
  if (!tenant) return res.status(404).json({ error: 'Client not found.' });

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const now = new Date();
    const cur = await client.query(`SELECT * FROM clm_licenses WHERE tenant_name = $1 FOR UPDATE`, [tenant]);
    if (!cur.rows.length) { await client.query('ROLLBACK'); return res.status(404).json({ error: 'This client has no CLM license.' }); }
    if (!action.from.includes(cur.rows[0].status)) {
      await client.query('ROLLBACK');
      return res.status(409).json({ error: `The license is ${cur.rows[0].status}, so it cannot be changed this way.` });
    }
    const email = req.user?.email || 'unknown';
    const r = await client.query(`UPDATE clm_licenses SET status = $2, updated_by = $3, updated_at = $4::timestamptz WHERE tenant_name = $1 RETURNING *`,
      [tenant, action.status, email, now.toISOString()]);
    await appendClmEvent(client, tenant, { eventType: action.event, actor: platformActor(req), details: { reason } }, now);
    await client.query('COMMIT');
    await auditSupportEvent(`CLM_${action.event}`, email, `tenant=${tenant} reason=${reason}`, req.ip);
    res.json(view(licenseFromRow(tenant, r.rows[0], now), await clmUsage(tenant)));
  } catch (err) {
    await client.query('ROLLBACK').catch(() => undefined);
    console.error('Error changing a CLM license:', err);
    res.status(500).json({ error: 'Could not change the license.' });
  } finally {
    client.release();
  }
};
