import { getClmLicense, clmUsage, licenseProblem } from '../lib/clmLicense';
import crypto from 'crypto';
import { Request, Response } from 'express';
import pool from '../config/db';
import { auditSupportEvent } from '../lib/supportAccess';
import {
  ClmError, Grant, Signed, SIGNED_ALG, SIGNED_TYPE, parseGrant, parsePublicKey, parseSigned, verifyGrant,
  checkGrantTime, checkGrantSuccession, kexGroupList,
} from '../lib/clmAuthority';
import { bindingSchedules } from '../lib/clmScheduler';
import { appendClmEvent } from '../lib/clmEvents';
import { tenantOf, refusePlatformRole, actorOf } from './clmController';
import { clmDeviceOf } from './clmDeviceController';

/**
 * Bindings and grants.
 *
 * A binding is one certificate on one service, on one helper. A grant is the approver's
 * signed statement of what CLM may do for that binding. The console stores and passes
 * grants on; it cannot write or change one. Each device checks every grant itself
 * against the approver key it pinned at enrollment.
 */

const BINDING_ID_RE = /^bnd_[a-z0-9_]{1,40}_[0-9a-f]{6}$/;
const LABEL_RE = /^[A-Za-z0-9][A-Za-z0-9 ._@:/-]{0,79}$/;

const bindingView = (r: any) => ({
  id: r.id, deviceId: r.device_id, host: r.host, deviceStatus: r.device_status, label: r.label, managedBy: r.managed_by,
  paused: r.paused, createdBy: r.created_by, createdAt: r.created_at,
});

/** The envelope exactly as the approver produced it, rebuilt from the stored bytes. */
const signedOf = (r: any): Signed => ({
  type: SIGNED_TYPE, alg: SIGNED_ALG, key_id: r.approver_key_id,
  body: Buffer.from(r.body, 'latin1').toString('base64'), signature: r.signature,
});

const grantView = (r: any) => {
  let g: Grant | null = null;
  try { g = parseGrant(Buffer.from(r.body, 'latin1')); } catch { g = null; }
  return {
    bindingId: r.binding_id, grantId: r.grant_id, version: r.version, approverKeyId: r.approver_key_id,
    expiresAt: r.expires_at, createdBy: r.created_by, createdAt: r.created_at,
    kind: g?.kind ?? r.kind ?? 'certificate',
    names: g?.names ?? [], ca: g && g.kind === 'certificate' ? g.ca.connector : null, action: g?.target.action ?? null,
    // For a key exchange grant: what the approver asked the listener to offer.
    keyExchange: g?.kex ? { profile: g.kex.profile, classicalClients: g.kex.classicalClients, groups: kexGroupList(g.kex),
      maxChangesPerSevenDays: g.renewal.maxOrdersPerSevenDays, verifyAddress: g.target.verifyAddress, verifySni: g.target.verifySni } : null,
    signed: signedOf(r),
  };
};

// The newest grant of each binding. An older version is never served once a newer one exists.
const LATEST_GRANTS = `
  SELECT g.* FROM clm_grants g
  JOIN (SELECT binding_id, MAX(version) AS version FROM clm_grants WHERE tenant_name = $1 GROUP BY binding_id) m
    ON m.binding_id = g.binding_id AND m.version = g.version
  JOIN clm_bindings b ON b.id = g.binding_id
  WHERE g.tenant_name = $1 AND g.revoked_at IS NULL`;

// GET /api/clm/bindings
export const listClmBindings = async (req: Request, res: Response) => {
  try {
    const tenant = tenantOf(req, res);
    if (!tenant) return;
    const r = await pool.query(
      `SELECT b.*, d.host, d.status AS device_status FROM clm_bindings b JOIN clm_devices d ON d.id = b.device_id
       WHERE b.tenant_name = $1 ORDER BY b.created_at`, [tenant]);
    const g = await pool.query(`${LATEST_GRANTS} ORDER BY g.binding_id`, [tenant]);
    const grants = new Map(g.rows.map(row => [row.binding_id, grantView(row)]));
    // When each binding renews on its own, and why not when it does not.
    const schedules = await bindingSchedules(tenant);
    res.json({ tenant, bindings: r.rows.map(row => ({ ...bindingView(row), grant: grants.get(row.id) || null, renewal: schedules.get(row.id) || null })) });
  } catch (err) {
    console.error('Error listing CLM bindings:', err);
    res.status(500).json({ error: 'Could not load the bindings.' });
  }
};

// POST /api/clm/bindings  { deviceId, label }  — proposes a certificate for automation.
// Nothing happens for a binding until the approver signs a grant for it.
export const createClmBinding = async (req: Request, res: Response) => {
  if (refusePlatformRole(req, res)) return;
  const tenant = tenantOf(req, res);
  if (!tenant) return;
  const deviceId = String(req.body?.deviceId || '');
  const label = String(req.body?.label || '').trim();
  if (!LABEL_RE.test(label)) return res.status(400).json({ error: 'Enter a short name for the binding, for example "portal on web04".' });

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const d = await client.query(`SELECT id, host, role, key_sha256 FROM clm_devices WHERE tenant_name = $1 AND id = $2 AND status = 'active'`, [tenant, deviceId]);
    if (!d.rows.length || d.rows[0].role !== 'helper') {
      await client.query('ROLLBACK');
      return res.status(400).json({ error: 'Choose an active helper device. A binding lives on the web server that holds the certificate.' });
    }
    await client.query(`SELECT 1 FROM clm_licenses WHERE tenant_name = $1 FOR UPDATE`, [tenant]);
    const lic = await getClmLicense(tenant, new Date(), client);
    if (lic.state !== 'active') { await client.query('ROLLBACK'); return res.status(403).json({ error: licenseProblem(lic) }); }
    const used = await clmUsage(tenant, client);
    if (used.bindings >= lic.maxBindings) {
      await client.query('ROLLBACK');
      return res.status(409).json({
        error: `The license allows ${lic.maxBindings} bindings and all are in use. Ask for a larger license.`,
        code: 'CLM_LICENSE_LIMIT', limit: lic.maxBindings, bindings: used.bindings,
      });
    }
    const slug = label.toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_+|_+$/g, '').slice(0, 40) || 'binding';
    const id = `bnd_${slug}_${crypto.randomBytes(3).toString('hex')}`;
    await client.query(`INSERT INTO clm_bindings (id, tenant_name, device_id, label, created_by) VALUES ($1, $2, $3, $4, $5)`,
      [id, tenant, deviceId, label, req.user?.email || 'unknown']);
    await appendClmEvent(client, tenant, { eventType: 'BINDING_CREATED', actor: actorOf(req), details: { binding_id: id, device_id: deviceId, label } });
    await client.query('COMMIT');
    res.status(201).json({
      tenant,
      binding: { id, deviceId, host: d.rows[0].host, label, paused: false },
      // What the approver needs to write the grant.
      forGrant: { tenant, binding_id: id, device_key_sha256: d.rows[0].key_sha256 },
    });
  } catch (err) {
    await client.query('ROLLBACK').catch(() => undefined);
    console.error('Error creating a CLM binding:', err);
    res.status(500).json({ error: 'Could not create the binding.' });
  } finally {
    client.release();
  }
};

// POST /api/clm/bindings/:id/pause  { paused }  — stops or resumes automation for a binding.
export const pauseClmBinding = async (req: Request, res: Response) => {
  if (refusePlatformRole(req, res)) return;
  const tenant = tenantOf(req, res);
  if (!tenant) return;
  const id = String(req.params.id || '');
  if (!BINDING_ID_RE.test(id) || typeof req.body?.paused !== 'boolean') return res.status(400).json({ error: 'Send the binding ID and paused: true or false.' });
  const paused: boolean = req.body.paused;
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const upd = await client.query(`UPDATE clm_bindings SET paused = $3 WHERE tenant_name = $1 AND id = $2 AND paused <> $3 RETURNING id`, [tenant, id, paused]);
    if (!upd.rows.length) {
      await client.query('ROLLBACK');
      const exists = await pool.query(`SELECT 1 FROM clm_bindings WHERE tenant_name = $1 AND id = $2`, [tenant, id]);
      return exists.rows.length ? res.json({ tenant, bindingId: id, paused }) : res.status(404).json({ error: 'No binding with that ID.' });
    }
    await appendClmEvent(client, tenant, { eventType: paused ? 'BINDING_PAUSED' : 'BINDING_RESUMED', actor: actorOf(req), details: { binding_id: id } });
    await client.query('COMMIT');
    res.json({ tenant, bindingId: id, paused });
  } catch (err) {
    await client.query('ROLLBACK').catch(() => undefined);
    console.error('Error pausing a CLM binding:', err);
    res.status(500).json({ error: 'Could not change the binding.' });
  } finally {
    client.release();
  }
};

// POST /api/clm/grants  { grant }  — output of `quarkshield-approver sign-grant`.
export const uploadClmGrant = async (req: Request, res: Response) => {
  if (refusePlatformRole(req, res)) return;
  const tenant = tenantOf(req, res);
  if (!tenant) return;

  const client = await pool.connect();
  try {
    let signed: Signed;
    let g: Grant;
    let bodyText: string;
    try {
      signed = parseSigned(req.body?.grant);
      const k = await client.query(`SELECT public_key FROM clm_approver_keys WHERE tenant_name = $1 AND key_id = $2 AND status = 'active'`, [tenant, signed.key_id]);
      if (!k.rows.length) throw new ClmError('it is not signed by an active approver key of this tenant');
      g = verifyGrant(signed, parsePublicKey(k.rows[0].public_key));
      bodyText = Buffer.from(signed.body, 'base64').toString('latin1');
      if (g.tenant !== tenant) throw new ClmError(`it is for tenant "${g.tenant}", not "${tenant}"`);
      checkGrantTime(g, new Date());

      const b = await client.query(
        `SELECT b.id, d.key_sha256, d.status, d.role FROM clm_bindings b JOIN clm_devices d ON d.id = b.device_id WHERE b.tenant_name = $1 AND b.id = $2`,
        [tenant, g.bindingId]);
      if (!b.rows.length) throw new ClmError(`this tenant has no binding "${g.bindingId}"`);
      if (b.rows[0].status !== 'active') throw new ClmError('the helper device of this binding is revoked');
      if (b.rows[0].key_sha256 !== g.deviceKeySha256) throw new ClmError('its helper key is not the key of the device this binding lives on');
      // A key exchange grant names no runner: nothing is ordered from a certificate authority.
      if (g.kind === 'certificate') {
        const runners = await client.query(
          `SELECT key_sha256 FROM clm_devices WHERE tenant_name = $1 AND role = 'runner' AND status = 'active' AND key_sha256 = ANY($2)`,
          [tenant, g.runnerKeySha256]);
        const known = new Set(runners.rows.map(r => r.key_sha256));
        const missing = g.runnerKeySha256.find(k2 => !known.has(k2));
        if (missing) throw new ClmError(`runner key ${missing.slice(0, 12)} is not an active runner of this tenant`);
      }
    } catch (e) {
      if (e instanceof ClmError) return res.status(400).json({ error: `The grant was refused: ${e.message}.` });
      throw e;
    }

    await client.query('BEGIN');
    // One upload at a time per binding, so two uploads cannot both pass the version check.
    await client.query(`SELECT pg_advisory_xact_lock(hashtext($1))`, [`clm_grants:${g.bindingId}`]);
    const last = await client.query(`SELECT version, body_sha256, kind FROM clm_grants WHERE binding_id = $1 ORDER BY version DESC LIMIT 1`, [g.bindingId]);
    const lastRec = last.rows.length ? { version: Number(last.rows[0].version), bodySha256: String(last.rows[0].body_sha256), kind: last.rows[0].kind as Grant['kind'] } : null;
    try { checkGrantSuccession(g, lastRec); } catch (e) {
      await client.query('ROLLBACK');
      if (e instanceof ClmError) return res.status(409).json({ error: `The grant was refused: ${e.message}.` });
      throw e;
    }
    if (lastRec && lastRec.version === g.version) {
      await client.query('ROLLBACK');
      return res.json({ tenant, bindingId: g.bindingId, version: g.version, alreadyOnRecord: true });
    }
    if (!lastRec && g.kind === 'key_exchange') {
      // The binding was adopted for a certificate if the helper reported one for it. Its
      // listener's key exchange then needs a binding of its own.
      const inUse = await client.query(`SELECT installed_fingerprint FROM clm_bindings WHERE id = $1`, [g.bindingId]);
      if (inUse.rows[0]?.installed_fingerprint) {
        await client.query('ROLLBACK');
        return res.status(409).json({ error: 'The grant was refused: this binding holds a certificate. Create a binding of its own for the key exchange.' });
      }
    }
    await client.query(
      `INSERT INTO clm_grants (binding_id, version, grant_id, tenant_name, body, body_sha256, signature, approver_key_id, runner_keys, expires_at, created_by, kind)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
      [g.bindingId, g.version, g.grantId, tenant, bodyText, g.bodySha256, signed.signature, signed.key_id, g.runnerKeySha256, g.expiresAt, req.user?.email || 'unknown', g.kind]);
    await appendClmEvent(client, tenant, {
      eventType: 'GRANT_ACCEPTED', actor: actorOf(req),
      details: { grant_id: g.grantId, binding_id: g.bindingId, version: g.version, body_sha256: g.bodySha256, approver_key_id: signed.key_id, names: g.names,
        ...(g.kex ? { kind: g.kind, profile: g.kex.profile, classical_clients: g.kex.classicalClients } : {}) },
    });
    await client.query('COMMIT');
    await auditSupportEvent('CLM_GRANT_ACCEPTED', req.user?.email || 'unknown', `tenant=${tenant} binding=${g.bindingId} version=${g.version}`, req.ip);
    res.status(201).json({ tenant, bindingId: g.bindingId, grantId: g.grantId, version: g.version, kind: g.kind, names: g.names, expiresAt: g.expiresAt });
  } catch (err) {
    await client.query('ROLLBACK').catch(() => undefined);
    console.error('Error storing a CLM grant:', err);
    res.status(500).json({ error: 'Could not store the grant.' });
  } finally {
    client.release();
  }
};

// GET /api/clm/device/grants — the newest grant of every binding that names this device.
// The device checks each one itself; this only decides what to send.
export const getClmDeviceGrants = async (req: Request, res: Response) => {
  try {
    const d = clmDeviceOf(req);
    const r = await pool.query(`${LATEST_GRANTS} AND (b.device_id = $2 OR $3 = ANY(g.runner_keys)) ORDER BY g.binding_id`, [d.tenant, d.id, d.keySha256]);
    res.json({ grants: r.rows.map(row => ({ bindingId: row.binding_id, version: row.version, signed: signedOf(row) })) });
  } catch (err) {
    console.error('Error listing grants for a CLM device:', err);
    res.status(500).json({ error: 'Could not load the grants.' });
  }
};
