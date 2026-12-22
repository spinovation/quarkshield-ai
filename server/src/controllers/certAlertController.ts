import { Request, Response } from 'express';
import { canAccessTenant } from '../middleware/auth';
import { getEffectiveTenant } from './fleetController';
import { assertPublicHost } from '../utils/ssrf';
import { auditSupportEvent } from '../lib/supportAccess';
import { newWebhookSecret, parseSettings, sampleItems } from '../lib/certExpiryAlerts';
import { ChannelOutcome, deliverEmail, deliverWebhook, loadSettings, runTenantAlerts, saveSettings } from '../lib/certExpiryAlertRunner';
import { postWebhook } from '../lib/alertWebhook';

/** Certificate expiry alert settings. Reading needs tenant access; changing needs a tenant admin (routes.ts). */

const tenantOf = (req: Request, res: Response): string | null => {
  const tenant = getEffectiveTenant(req);
  if (!tenant || !canAccessTenant(req, tenant)) {
    res.status(403).json({ error: 'Tenant could not be resolved.' });
    return null;
  }
  return tenant;
};

const hostOf = (url: string) => { try { return new URL(url).hostname.replace(/^\[|\]$/g, '').toLowerCase(); } catch { return ''; } };

// The signing secret is shown once, when it is created. Afterwards only whether one exists.
const publicView = (s: Awaited<ReturnType<typeof loadSettings>>) => ({
  enabled: s.enabled, emails: s.emails, webhookUrl: s.webhookUrl, webhookSecretSet: !!s.secret, lastRun: s.lastRun,
});

// GET /api/alerts/cert-expiry
export const getCertAlertSettings = async (req: Request, res: Response) => {
  try {
    const tenant = tenantOf(req, res);
    if (!tenant) return;
    res.json({ tenant, ...publicView(await loadSettings(tenant)) });
  } catch (err) {
    console.error('Error reading certificate alert settings:', err);
    res.status(500).json({ error: 'Could not load the alert settings.' });
  }
};

// PUT /api/alerts/cert-expiry  { enabled, emails, webhookUrl, rotateSecret? }
export const saveCertAlertSettings = async (req: Request, res: Response) => {
  try {
    const tenant = tenantOf(req, res);
    if (!tenant) return;
    const parsed = parseSettings(req.body);
    if (!parsed.ok) return res.status(400).json({ error: parsed.error });
    const next = parsed.settings;
    if (next.enabled && !next.emails.length && !next.webhookUrl) {
      return res.status(400).json({ error: 'Enter an email address or a webhook address, or turn the alerts off.' });
    }
    if (next.webhookUrl) {
      try { await assertPublicHost(hostOf(next.webhookUrl)); }
      catch (e: any) { return res.status(400).json({ error: `Webhook refused: ${e?.message || 'not a public address'}. Only public internet addresses are allowed.` }); }
    }

    const before = await loadSettings(tenant);
    // A new destination gets a new secret, so the old receiver cannot sign for the new one.
    const needSecret = !!next.webhookUrl && (!before.secret || req.body?.rotateSecret === true || hostOf(before.webhookUrl) !== hostOf(next.webhookUrl));
    const secret = needSecret ? newWebhookSecret() : null;
    await saveSettings(tenant, next, secret);
    await auditSupportEvent('CERT_ALERT_SETTINGS_UPDATED', req.user?.email || 'unknown',
      `tenant=${tenant} enabled=${next.enabled} emails=${next.emails.length} webhook=${next.webhookUrl ? hostOf(next.webhookUrl) : 'none'}${secret ? ' secret=new' : ''}`, req.ip);

    // Send what is already due now, so the admin does not wait an hour to see it work.
    if (next.enabled) runTenantAlerts(tenant).catch(e => console.error('[certExpiryAlerts] first check failed:', e?.message || e));

    res.json({ tenant, ...publicView(await loadSettings(tenant)), ...(secret ? { webhookSecret: secret } : {}) });
  } catch (err) {
    console.error('Error saving certificate alert settings:', err);
    res.status(500).json({ error: 'Could not save the alert settings.' });
  }
};

const lastTest = new Map<string, number>();
const TEST_GAP_MS = 30_000;

// POST /api/alerts/cert-expiry/test — sends example certificates to the saved destinations.
export const testCertAlert = async (req: Request, res: Response) => {
  try {
    const tenant = tenantOf(req, res);
    if (!tenant) return;
    const key = tenant.toLowerCase();
    const wait = TEST_GAP_MS - (Date.now() - (lastTest.get(key) || 0));
    if (wait > 0) return res.status(429).json({ error: `Wait ${Math.ceil(wait / 1000)} seconds before sending another test.` });

    const s = await loadSettings(tenant);
    if (!s.emails.length && !s.webhookUrl) return res.status(400).json({ error: 'Save an email address or a webhook address first.' });
    lastTest.set(key, Date.now());

    const deps = {
      sendEmail: async (m: any) => (await import('./adminController')).sendSupportEmail(m),
      postWebhook, now: () => new Date(),
    };
    const items = sampleItems(deps.now());
    const out: { email?: ChannelOutcome; webhook?: ChannelOutcome } = {};
    if (s.emails.length) out.email = await deliverEmail(tenant, s.emails, items, deps, true);
    if (s.webhookUrl && s.secret) out.webhook = await deliverWebhook(tenant, s.webhookUrl, s.secret, items, deps, true);
    res.json(out);
  } catch (err) {
    console.error('Error sending a test certificate alert:', err);
    res.status(500).json({ error: 'Could not send the test.' });
  }
};
