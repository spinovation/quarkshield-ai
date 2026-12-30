import crypto from 'crypto';
import { Request, Response, NextFunction } from 'express';
import pool from '../config/db';
import { getClmLicense, licenseProblem, clmUsage, hasRunningJob } from '../lib/clmLicense';
import { auditSupportEvent } from '../lib/supportAccess';
import { ClmError, parsePublicKey, parseSigned, verifyEnrollment, Signed } from '../lib/clmAuthority';
import { requestKeyId, verifyRequest, SignedHeaders } from '../lib/clmDeviceAuth';
import { appendClmEvent } from '../lib/clmEvents';
import { tenantOf, refusePlatformRole, actorOf } from './clmController';

/**
 * CLM devices: enrollment codes, enrollment, the device list, and the check that
 * every device request is signed by an enrolled device key.
 *
 * Enrollment needs two things from two different people: a one-time code from a
 * tenant administrator (this console) and an enrollment signed by the approver (never
 * this console). Neither one alone enrolls a device.
 */

const ENROLL_CODE_TTL_MS = 60 * 60 * 1000;
const NONCE_KEEP = `15 minutes`;
const HOST_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$/;
const DEVICE_ID_RE = /^dev_[0-9a-f]{20}$/;

const sha256Hex = (s: string) => crypto.createHash('sha256').update(s).digest('hex');
const header = (req: Request, name: string): string => { const v = req.headers[name]; return typeof v === 'string' ? v : ''; };

const signedHeadersOf = (req: Request): SignedHeaders => ({
  contentDigest: header(req, 'content-digest'), signatureInput: header(req, 'signature-input'), signature: header(req, 'signature'),
});

const targetOf = (req: Request) => {
  const url = req.originalUrl || '';
  const q = url.indexOf('?');
  return {
    method: req.method, path: q < 0 ? url : url.slice(0, q), query: q < 0 ? '' : url.slice(q + 1),
    body: ((req as any).rawBody as Buffer | undefined) || Buffer.alloc(0),
  };
};

/**
 * A device may talk to the server while the license is active. After it ends, a device
 * may still finish a renewal that had already started, so no web server is left half way
 * through a certificate switch. No new job can start without an active license.
 */
const deviceMayWork = async (tenant: string): Promise<string> => {
  const lic = await getClmLicense(tenant);
  if (lic.state === 'active' || (lic.state !== 'none' && await hasRunningJob(tenant))) return '';
  return licenseProblem(lic);
};

export interface ClmDevice { id: string; tenant: string; role: 'helper' | 'runner'; host: string; keySha256: string }
export const clmDeviceOf = (req: Request): ClmDevice => (req as any).clmDevice;

// One answer for every way a device can fail to identify itself, so the reply does not
// tell a stranger which key thumbprints exist.
const notRecognized = (res: Response) => res.status(401).json({ error: 'The request is not from a recognized device.' });

/** Guard for device routes: the request must be signed by an active, enrolled device. */
export const requireClmDevice = async (req: Request, res: Response, next: NextFunction) => {
  try {
    const headers = signedHeadersOf(req);
    let claimed: string;
    try { claimed = requestKeyId(headers); } catch { return notRecognized(res); }
    const r = await pool.query(`SELECT id, tenant_name, role, host, public_key, key_sha256 FROM clm_devices WHERE key_sha256 = $1 AND status = 'active'`, [claimed]);
    if (!r.rows.length) return notRecognized(res);
    const d = r.rows[0];
    let nonce: string;
    try { nonce = verifyRequest(parsePublicKey(d.public_key), targetOf(req), headers, new Date()); } catch (e) {
      if (e instanceof ClmError) return notRecognized(res);
      throw e;
    }
    // A signed request is good once. The row outlives the five minutes the request is valid for.
    const seen = await pool.query(`INSERT INTO clm_device_nonces (device_id, nonce) VALUES ($1, $2) ON CONFLICT DO NOTHING`, [d.id, nonce]);
    if (!seen.rowCount) return res.status(401).json({ error: 'This request was already used.' });
    const stop = await deviceMayWork(d.tenant_name);
    if (stop) return res.status(403).json({ error: stop });
    (req as any).clmDevice = { id: d.id, tenant: d.tenant_name, role: d.role, host: d.host, keySha256: d.key_sha256 } as ClmDevice;
    pool.query(`UPDATE clm_devices SET last_seen_at = now() WHERE id = $1`, [d.id]).catch(() => undefined);
    pool.query(`DELETE FROM clm_device_nonces WHERE device_id = $1 AND seen_at < now() - interval '${NONCE_KEEP}'`, [d.id]).catch(() => undefined);
    next();
  } catch (err) {
    console.error('Error checking a CLM device request:', err);
    res.status(500).json({ error: 'Could not check the device request.' });
  }
};

const deviceView = (r: any) => ({
  id: r.id, role: r.role, host: r.host, keySha256: r.key_sha256, keyProtection: r.key_protection, status: r.status,
  approverKeyId: r.approver_key_id, createdAt: r.created_at, lastSeenAt: r.last_seen_at, revokedAt: r.revoked_at, revokedBy: r.revoked_by,
});

// GET /api/clm/devices
export const listClmDevices = async (req: Request, res: Response) => {
  try {
    const tenant = tenantOf(req, res);
    if (!tenant) return;
    const r = await pool.query(`SELECT * FROM clm_devices WHERE tenant_name = $1 ORDER BY created_at`, [tenant]);
    res.json({ tenant, devices: r.rows.map(deviceView) });
  } catch (err) {
    console.error('Error listing CLM devices:', err);
    res.status(500).json({ error: 'Could not load the devices.' });
  }
};

// POST /api/clm/enroll-codes  { role, host }  — the code is shown once.
export const createEnrollCode = async (req: Request, res: Response) => {
  if (refusePlatformRole(req, res)) return;
  const tenant = tenantOf(req, res);
  if (!tenant) return;
  const role = String(req.body?.role || '');
  const host = String(req.body?.host || '').trim();
  if (role !== 'helper' && role !== 'runner') return res.status(400).json({ error: 'Choose a role: helper or runner.' });
  if (!HOST_RE.test(host)) return res.status(400).json({ error: 'Enter the host name of the device (letters, digits, dots, dashes and underscores).' });

  const code = 'qsclm_' + crypto.randomBytes(24).toString('base64url');
  const expiresAt = new Date(Date.now() + ENROLL_CODE_TTL_MS);
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    // One row per tenant to wait on, so two requests cannot both take the last place.
    await client.query(`SELECT 1 FROM clm_licenses WHERE tenant_name = $1 FOR UPDATE`, [tenant]);
    const lic = await getClmLicense(tenant, new Date(), client);
    if (lic.state !== 'active') { await client.query('ROLLBACK'); return res.status(403).json({ error: licenseProblem(lic) }); }
    const used = await clmUsage(tenant, client);
    if (used.devices + used.pendingCodes >= lic.maxDevices) {
      await client.query('ROLLBACK');
      return res.status(409).json({
        error: `The license allows ${lic.maxDevices} devices. ${used.devices} are enrolled and ${used.pendingCodes} enrollment codes are waiting to be used. Revoke a device, wait for a code to expire, or ask for a larger license.`,
        code: 'CLM_LICENSE_LIMIT', limit: lic.maxDevices, devices: used.devices, pendingCodes: used.pendingCodes,
      });
    }
    await client.query(
      `INSERT INTO clm_enroll_codes (code_hash, tenant_name, role, host, created_by, expires_at) VALUES ($1, $2, $3, $4, $5, $6)`,
      [sha256Hex(code), tenant, role, host, req.user?.email || 'unknown', expiresAt]);
    await appendClmEvent(client, tenant, { eventType: 'ENROLL_CODE_CREATED', actor: actorOf(req), details: { role, host } });
    await client.query('COMMIT');
    res.status(201).json({ tenant, role, host, code, expiresAt });
  } catch (err) {
    await client.query('ROLLBACK').catch(() => undefined);
    console.error('Error creating a CLM enrollment code:', err);
    res.status(500).json({ error: 'Could not create the enrollment code.' });
  } finally {
    client.release();
  }
};

const BAD_CODE = 'The enrollment code is not valid, has expired or was already used.';

// POST /api/clm/device/enroll  { code, enrollment }  — no login; signed by the device key.
export const enrollClmDevice = async (req: Request, res: Response) => {
  const code = typeof req.body?.code === 'string' ? req.body.code : '';
  if (!/^qsclm_[A-Za-z0-9_-]{32}$/.test(code)) return res.status(403).json({ error: BAD_CODE });
  const codeHash = sha256Hex(code);

  const client = await pool.connect();
  try {
    const c = await client.query(`SELECT tenant_name, role, host FROM clm_enroll_codes WHERE code_hash = $1 AND used_at IS NULL AND expires_at > now()`, [codeHash]);
    if (!c.rows.length) return res.status(403).json({ error: BAD_CODE });
    const { tenant_name: tenant, role, host } = c.rows[0];
    const lic = await getClmLicense(tenant);
    if (lic.state !== 'active') return res.status(403).json({ error: licenseProblem(lic) });

    let signed: Signed;
    let enrollment: ReturnType<typeof verifyEnrollment>;
    try {
      signed = parseSigned(req.body?.enrollment);
      const k = await client.query(`SELECT public_key FROM clm_approver_keys WHERE tenant_name = $1 AND key_id = $2 AND status = 'active'`, [tenant, signed.key_id]);
      if (!k.rows.length) throw new ClmError('it is not signed by an active approver key of this tenant');
      enrollment = verifyEnrollment(signed, parsePublicKey(k.rows[0].public_key));
      if (enrollment.tenant !== tenant) throw new ClmError('it is for a different tenant');
      if (enrollment.role !== role || enrollment.host !== host) throw new ClmError(`the code was created for ${role} "${host}", and the enrollment is for ${enrollment.role} "${enrollment.host}"`);
      // The caller must hold the device key the approver signed for.
      verifyRequest(parsePublicKey(enrollment.devicePublicKey), targetOf(req), signedHeadersOf(req), new Date());
    } catch (e) {
      if (e instanceof ClmError) return res.status(400).json({ error: `The enrollment was refused: ${e.message}.` });
      throw e;
    }

    const id = 'dev_' + crypto.randomBytes(10).toString('hex');
    await client.query('BEGIN');
    // Taking the code and creating the device happen together or not at all.
    const used = await client.query(`UPDATE clm_enroll_codes SET used_at = now(), device_id = $2 WHERE code_hash = $1 AND used_at IS NULL AND expires_at > now()`, [codeHash, id]);
    if (!used.rowCount) { await client.query('ROLLBACK'); return res.status(403).json({ error: BAD_CODE }); }
    // The code held a place when it was created. This catches a license made smaller since.
    await client.query(`SELECT 1 FROM clm_licenses WHERE tenant_name = $1 FOR UPDATE`, [tenant]);
    if ((await clmUsage(tenant, client)).devices >= lic.maxDevices) {
      await client.query('ROLLBACK');
      return res.status(409).json({ error: `The license allows ${lic.maxDevices} devices and all are in use.`, code: 'CLM_LICENSE_LIMIT' });
    }
    const ins = await client.query(
      `INSERT INTO clm_devices (id, tenant_name, role, host, public_key, key_sha256, key_protection, enrollment, approver_key_id)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) ON CONFLICT (key_sha256) DO NOTHING`,
      [id, tenant, role, host, enrollment.devicePublicKey, enrollment.deviceKeySha256, enrollment.keyProtection, JSON.stringify(signed), signed.key_id]);
    if (!ins.rowCount) { await client.query('ROLLBACK'); return res.status(409).json({ error: 'This device key is already enrolled. Create a new device key.' }); }
    await appendClmEvent(client, tenant, {
      eventType: 'DEVICE_ENROLLED', actor: `device:${host}`,
      details: { device_id: id, role, host, device_key_sha256: enrollment.deviceKeySha256, approver_key_id: signed.key_id, key_protection: enrollment.keyProtection },
    });
    await client.query('COMMIT');
    await auditSupportEvent('CLM_DEVICE_ENROLLED', `device:${host}`, `tenant=${tenant} device=${id} role=${role}`, req.ip);
    res.status(201).json({ deviceId: id, tenant, role, host });
  } catch (err) {
    await client.query('ROLLBACK').catch(() => undefined);
    console.error('Error enrolling a CLM device:', err);
    res.status(500).json({ error: 'Could not enroll the device.' });
  } finally {
    client.release();
  }
};

// POST /api/clm/devices/:id/revoke — the device can no longer sign in. Kept on record.
export const revokeClmDevice = async (req: Request, res: Response) => {
  if (refusePlatformRole(req, res)) return;
  const tenant = tenantOf(req, res);
  if (!tenant) return;
  const id = String(req.params.id || '');
  if (!DEVICE_ID_RE.test(id)) return res.status(400).json({ error: 'Not a device ID.' });
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const upd = await client.query(
      `UPDATE clm_devices SET status = 'revoked', revoked_at = now(), revoked_by = $3 WHERE tenant_name = $1 AND id = $2 AND status = 'active' RETURNING *`,
      [tenant, id, req.user?.email || 'unknown']);
    if (!upd.rows.length) { await client.query('ROLLBACK'); return res.status(404).json({ error: 'No active device with that ID.' }); }
    await appendClmEvent(client, tenant, { eventType: 'DEVICE_REVOKED', actor: actorOf(req), details: { device_id: id, host: upd.rows[0].host } });
    await client.query('COMMIT');
    await auditSupportEvent('CLM_DEVICE_REVOKED', req.user?.email || 'unknown', `tenant=${tenant} device=${id}`, req.ip);
    res.json({ tenant, device: deviceView(upd.rows[0]) });
  } catch (err) {
    await client.query('ROLLBACK').catch(() => undefined);
    console.error('Error revoking a CLM device:', err);
    res.status(500).json({ error: 'Could not revoke the device.' });
  } finally {
    client.release();
  }
};

// GET /api/clm/device/self — a device checks that it is enrolled and active.
export const getClmDeviceSelf = (req: Request, res: Response) => {
  const d = clmDeviceOf(req);
  res.json({ deviceId: d.id, tenant: d.tenant, role: d.role, host: d.host, status: 'active' });
};
