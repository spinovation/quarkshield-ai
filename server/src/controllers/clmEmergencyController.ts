import { Request, Response } from 'express';
import { auditSupportEvent } from '../lib/supportAccess';
import { EmergencyRefused, listEmergencyOrders, storeEmergency } from '../lib/clmEmergency';
import { tenantOf, refusePlatformRole, actorOf } from './clmController';

/**
 * Emergency rotation orders.
 *
 * The approver signs an order with `quarkshield-approver sign-emergency`, naming the
 * bindings whose certificates must be replaced now. A tenant admin uploads it here. The
 * console cannot write or change an order: every device checks it against the approver
 * key it pinned at enrollment before it skips a maintenance window.
 */

// GET /api/clm/emergency-orders
export const listClmEmergencyOrders = async (req: Request, res: Response) => {
  try {
    const tenant = tenantOf(req, res);
    if (!tenant) return;
    res.json({ tenant, orders: await listEmergencyOrders(tenant) });
  } catch (err) {
    console.error('Error listing CLM emergency orders:', err);
    res.status(500).json({ error: 'Could not load the emergency orders.' });
  }
};

// POST /api/clm/emergency-orders  { order }  — output of `quarkshield-approver sign-emergency`.
export const uploadClmEmergencyOrder = async (req: Request, res: Response) => {
  if (refusePlatformRole(req, res)) return;
  const tenant = tenantOf(req, res);
  if (!tenant) return;
  const body = req.body;
  if (body === null || typeof body !== 'object' || Array.isArray(body) || Object.keys(body).some(k => k !== 'order')) {
    return res.status(400).json({ error: 'Send order: the file written by quarkshield-approver sign-emergency.' });
  }
  try {
    const out = await storeEmergency(tenant, body.order, { email: req.user?.email || 'unknown', actor: actorOf(req) });
    if (!out.alreadyOnRecord) {
      await auditSupportEvent('CLM_EMERGENCY_ORDERED', req.user?.email || 'unknown',
        `tenant=${tenant} order=${out.order.id} reason=${out.order.reason} bindings=${out.order.bindingCount}`, req.ip);
    }
    res.status(out.alreadyOnRecord ? 200 : 201).json({ tenant, ...out });
  } catch (err) {
    if (err instanceof EmergencyRefused) return res.status(err.status).json({ error: err.message, ...(err.problems.length ? { problems: err.problems } : {}) });
    console.error('Error storing a CLM emergency order:', err);
    res.status(500).json({ error: 'Could not store the emergency order.' });
  }
};
