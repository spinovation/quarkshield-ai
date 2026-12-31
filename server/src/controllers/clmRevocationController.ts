import { Request, Response } from 'express';
import pool from '../config/db';
import { auditSupportEvent } from '../lib/supportAccess';
import { ClmError } from '../lib/clmAuthority';
import {
  RevocationRefused, cancelRevocation, leaseConfirmation, leaseRevocation, parseConfirmResult, parseRevocationResult, reportConfirmation, reportRevocation,
  revocationView, revocationsForHelper, storeRevocation,
} from '../lib/clmRevocations';
import { tenantOf, refusePlatformRole, actorOf } from './clmController';
import { clmDeviceOf } from './clmDeviceController';

/**
 * Certificate revocation orders.
 *
 * The approver signs an order for one certificate with `quarkshield-approver
 * sign-revocation`. A tenant admin uploads it here. The console cannot write or change
 * an order, and a runner carries one out only after checking it against the approver
 * key it pinned at enrollment.
 */

const ORDER_ID_RE = /^[a-z0-9][a-z0-9_.-]{0,63}$/;
const BINDING_ID_RE = /^bnd_[a-z0-9_]{1,40}_[0-9a-f]{6}$/;

// GET /api/clm/revocations?bindingId=
export const listClmRevocations = async (req: Request, res: Response) => {
  try {
    const tenant = tenantOf(req, res);
    if (!tenant) return;
    const bindingId = typeof req.query.bindingId === 'string' && BINDING_ID_RE.test(req.query.bindingId) ? req.query.bindingId : null;
    const r = await pool.query(
      `SELECT * FROM clm_revocations WHERE tenant_name = $1 AND ($2::text IS NULL OR binding_id = $2) ORDER BY created_at DESC, id LIMIT 200`, [tenant, bindingId]);
    res.json({ tenant, revocations: r.rows.map(revocationView) });
  } catch (err) {
    console.error('Error listing CLM revocation orders:', err);
    res.status(500).json({ error: 'Could not load the revocation orders.' });
  }
};

// POST /api/clm/revocations  { order, certificate_pem? }  — output of `quarkshield-approver sign-revocation`.
export const uploadClmRevocation = async (req: Request, res: Response) => {
  if (refusePlatformRole(req, res)) return;
  const tenant = tenantOf(req, res);
  if (!tenant) return;
  const body = req.body;
  if (body === null || typeof body !== 'object' || Array.isArray(body) || Object.keys(body).some(k => k !== 'order' && k !== 'certificate_pem')) {
    return res.status(400).json({ error: 'Send order and, when this binding has no record of the certificate, certificate_pem.' });
  }
  try {
    const out = await storeRevocation(tenant, { order: body.order, certificatePem: body.certificate_pem }, { email: req.user?.email || 'unknown', actor: actorOf(req) });
    if (!out.alreadyOnRecord) {
      await auditSupportEvent('CLM_REVOCATION_ORDERED', req.user?.email || 'unknown',
        `tenant=${tenant} order=${out.revocation.id} binding=${out.revocation.bindingId} fingerprint=${out.revocation.fingerprintSha256}`, req.ip);
    }
    res.status(out.alreadyOnRecord ? 200 : 201).json({ tenant, ...out });
  } catch (err) {
    if (err instanceof RevocationRefused) return res.status(err.status).json({ error: err.message });
    console.error('Error storing a CLM revocation order:', err);
    res.status(500).json({ error: 'Could not store the revocation order.' });
  }
};

// POST /api/clm/revocations/:id/cancel — withdraws an order no runner has carried out yet.
export const cancelClmRevocation = async (req: Request, res: Response) => {
  if (refusePlatformRole(req, res)) return;
  const tenant = tenantOf(req, res);
  if (!tenant) return;
  const id = String(req.params.id || '');
  if (!ORDER_ID_RE.test(id)) return res.status(404).json({ error: 'No revocation order with that ID.' });
  try {
    res.json({ tenant, revocation: await cancelRevocation(tenant, id, actorOf(req)) });
  } catch (err) {
    if (err instanceof RevocationRefused) return res.status(err.status).json({ error: err.message });
    console.error('Error cancelling a CLM revocation order:', err);
    res.status(500).json({ error: 'Could not cancel the revocation order.' });
  }
};

// POST /api/clm/device/revocations/lease — the next order this runner may carry out, or { revocation: null }.
export const leaseClmRevocation = async (req: Request, res: Response) => {
  try {
    res.json({ revocation: await leaseRevocation(clmDeviceOf(req)) });
  } catch (err) {
    console.error('Error leasing a CLM revocation order:', err);
    res.status(500).json({ error: 'Could not look for a revocation order.' });
  }
};

// POST /api/clm/device/revocations/:id/result  { outcome, ... }
export const reportClmRevocation = async (req: Request, res: Response) => {
  try {
    const d = clmDeviceOf(req);
    const id = String(req.params.id || '');
    if (d.role !== 'runner' || !ORDER_ID_RE.test(id)) return res.status(409).json({ error: 'This device does not hold a lease on that revocation order.' });
    let input;
    try { input = parseRevocationResult(req.body); } catch (e) {
      if (e instanceof ClmError) return res.status(400).json({ error: `The result was refused: ${e.message}.` });
      throw e;
    }
    res.json(await reportRevocation(d, id, input));
  } catch (err) {
    if (err instanceof RevocationRefused) return res.status(err.status).json({ error: err.message });
    console.error('Error recording a CLM revocation result:', err);
    res.status(500).json({ error: 'Could not record the result.' });
  }
};

// POST /api/clm/device/revocations/confirmations/lease — the next accepted revocation this runner should look for in the authority's list, or { revocation: null }.
export const leaseClmRevocationCheck = async (req: Request, res: Response) => {
  try {
    res.json({ revocation: await leaseConfirmation(clmDeviceOf(req)) });
  } catch (err) {
    console.error('Error leasing a CLM revocation check:', err);
    res.status(500).json({ error: 'Could not look for a revocation to check.' });
  }
};

// POST /api/clm/device/revocations/:id/confirmation  { outcome, ... }
export const reportClmRevocationCheck = async (req: Request, res: Response) => {
  try {
    const d = clmDeviceOf(req);
    const id = String(req.params.id || '');
    if (d.role !== 'runner' || !ORDER_ID_RE.test(id)) return res.status(409).json({ error: 'This device does not hold a lease on a check of that revocation order.' });
    let input;
    try { input = parseConfirmResult(req.body); } catch (e) {
      if (e instanceof ClmError) return res.status(400).json({ error: `The result was refused: ${e.message}.` });
      throw e;
    }
    res.json(await reportConfirmation(d, id, input));
  } catch (err) {
    if (err instanceof RevocationRefused) return res.status(err.status).json({ error: err.message });
    console.error('Error recording a CLM revocation check:', err);
    res.status(500).json({ error: 'Could not record the result.' });
  }
};

// GET /api/clm/device/revocations — for a helper: the orders for the bindings that live on it.
export const getClmDeviceRevocations = async (req: Request, res: Response) => {
  try {
    res.json({ revocations: await revocationsForHelper(clmDeviceOf(req)) });
  } catch (err) {
    console.error('Error listing revocation orders for a CLM device:', err);
    res.status(500).json({ error: 'Could not load the revocation orders.' });
  }
};
