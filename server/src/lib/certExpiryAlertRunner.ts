/**
 * Certificate expiry alerts: settings, the hourly check and delivery.
 *
 * Nothing is sent for a tenant until one of its admins saves settings, and a certificate
 * is recorded as reported only after the channel accepted the message. A channel that
 * fails is tried again at the next check, without repeating what the other one sent.
 */
import pool from '../config/db';
import { seal, open } from '../utils/secretbox';
import { buildInventoryView, normTenant } from './certInventory';
import {
  AlertChannel, AlertItem, AlertSettings, buildEmail, buildWebhookPayload, pendingAlerts, sentKey, signWebhook,
} from './certExpiryAlerts';
import { postWebhook as realPostWebhook, WebhookResult } from './alertWebhook';

const KEYS = {
  enabled: 'cert_alert_enabled', emails: 'cert_alert_emails', webhookUrl: 'cert_alert_webhook_url',
  secret: 'cert_alert_webhook_secret', lastRun: 'cert_alert_last_run',
} as const;
const MAX_CERTS = 5000;
// The earliest stage starts 30 days out (certInventory.expiryStatus); later ones cannot alert yet.
const LOOKAHEAD_DAYS = 35;
const CHECK_EVERY_MS = 60 * 60 * 1000;
const FIRST_CHECK_MS = 3 * 60 * 1000;

export interface ChannelOutcome { reported: number; ok: boolean; detail: string }
export interface LastRun { at: string; email?: ChannelOutcome; webhook?: ChannelOutcome }
export interface StoredSettings extends AlertSettings { secret: string | null; lastRun: LastRun | null }

export interface Deps {
  sendEmail: (m: { to: string; subject: string; text: string; html: string }) => Promise<{ success: boolean; error?: string }>;
  postWebhook: (url: string, body: string, signature: string) => Promise<WebhookResult>;
  now: () => Date;
}
const defaultDeps: Deps = {
  // Imported on use: adminController pulls in most of the server.
  sendEmail: async m => (await import('../controllers/adminController')).sendSupportEmail(m),
  postWebhook: realPostWebhook,
  now: () => new Date(),
};

export const consoleUrl = () => (process.env.APP_BASE_URL || 'https://quarkshield.ai').replace(/\/+$/, '');

// ---- Settings -----------------------------------------------------------------------

export async function loadSettings(tenant: string): Promise<StoredSettings> {
  const { rows } = await pool.query(
    'SELECT key, value FROM tenant_settings WHERE LOWER(tenant_name) = LOWER($1) AND key = ANY($2)',
    [tenant, Object.values(KEYS)]);
  const v = new Map<string, string>(rows.map(r => [r.key, r.value]));
  let lastRun: LastRun | null = null;
  try { lastRun = v.has(KEYS.lastRun) ? JSON.parse(v.get(KEYS.lastRun)!) : null; } catch { /* unreadable: treat as none */ }
  return {
    enabled: v.get(KEYS.enabled) === 'true',
    emails: (v.get(KEYS.emails) || '').split(',').filter(Boolean),
    webhookUrl: v.get(KEYS.webhookUrl) || '',
    secret: open(v.get(KEYS.secret)),
    lastRun,
  };
}

async function put(tenant: string, key: string, value: string): Promise<void> {
  await pool.query(
    `INSERT INTO tenant_settings (tenant_name, key, value, updated_at) VALUES ($1, $2, $3, now())
     ON CONFLICT (tenant_name, key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`,
    [normTenant(tenant), key, value]);
}

export async function saveSettings(tenant: string, s: AlertSettings, secret: string | null): Promise<void> {
  // Rows written under another spelling of the tenant name would shadow these.
  await pool.query(
    'DELETE FROM tenant_settings WHERE LOWER(tenant_name) = LOWER($1) AND tenant_name <> $2 AND key = ANY($3)',
    [tenant, normTenant(tenant), Object.values(KEYS)]);
  await put(tenant, KEYS.enabled, String(s.enabled));
  await put(tenant, KEYS.emails, s.emails.join(','));
  await put(tenant, KEYS.webhookUrl, s.webhookUrl);
  if (secret) await put(tenant, KEYS.secret, seal(secret));
}

// ---- Delivery -----------------------------------------------------------------------

export async function deliverEmail(tenant: string, emails: string[], items: AlertItem[], deps: Deps, test = false): Promise<ChannelOutcome> {
  const mail = buildEmail(tenant, items, consoleUrl(), test);
  const results = await Promise.all(emails.map(to => deps.sendEmail({ to, ...mail }).catch(e => ({ success: false, error: String(e?.message || e) }))));
  const failed = results.filter(r => !r.success);
  // One accepted copy is enough to count the certificates as reported.
  const ok = failed.length < results.length;
  return {
    reported: items.length, ok,
    detail: !failed.length ? `Sent to ${emails.length} address${emails.length === 1 ? '' : 'es'}.`
      : ok ? `Sent, but ${failed.length} of ${emails.length} addresses failed.`
      : 'The email could not be sent.',
  };
}

export async function deliverWebhook(tenant: string, url: string, secret: string, items: AlertItem[], deps: Deps, test = false): Promise<ChannelOutcome> {
  const now = deps.now();
  const body = JSON.stringify(buildWebhookPayload(tenant, items, now, test));
  const r = await deps.postWebhook(url, body, signWebhook(secret, body, now)).catch(e => ({ ok: false, detail: String(e?.message || e) }));
  return { reported: items.length, ok: r.ok, detail: r.ok ? 'Delivered.' : r.detail };
}

// ---- The check ----------------------------------------------------------------------

async function loadView(tenant: string, now: Date) {
  const certs = (await pool.query(
    `SELECT id, fingerprint256, subject_dn, issuer_dn, serial_number, is_ca, is_self_signed,
            signature_label, a1_status, not_before, not_after, san_dns, san_ip, san_count,
            ext_key_usage, public_key_algorithm, public_key_bits, is_public_tls
       FROM pki_certificates
      WHERE LOWER(tenant_name) = LOWER($1) AND is_ca = false
        AND not_after < $2::timestamptz + interval '${LOOKAHEAD_DAYS} days'
      ORDER BY not_after DESC LIMIT ${MAX_CERTS}`, [tenant, now.toISOString()])).rows;
  if (!certs.length) return [];
  const sightings = (await pool.query(
    `SELECT cert_id, source, host, path, service, confidence, managed_by, detail, seen_at
       FROM pki_cert_sightings WHERE cert_id = ANY($1)`, [certs.map(c => c.id)])).rows;
  return buildInventoryView(certs, sightings, now);
}

export type RunResult = { tenant: string; skipped: string } | { tenant: string; email?: ChannelOutcome; webhook?: ChannelOutcome };

/** Check one tenant and send what is new. Safe to call at any time and from two servers. */
export async function runTenantAlerts(tenant: string, deps: Deps = defaultDeps): Promise<RunResult> {
  const settings = await loadSettings(tenant);
  if (!settings.enabled) return { tenant, skipped: 'off' };
  if (!settings.emails.length && !settings.webhookUrl) return { tenant, skipped: 'no destination' };

  const db = await pool.connect();
  const lockKey = `certalert:${normTenant(tenant)}`;
  try {
    // Held on this connection until released, so two checks cannot send the same alert.
    if (!(await db.query('SELECT pg_try_advisory_lock(hashtext($1)) AS ok', [lockKey])).rows[0].ok) return { tenant, skipped: 'already running' };
    try {
      const now = deps.now();
      const view = await loadView(tenant, now);
      const sent = new Set<string>((await db.query(
        'SELECT cert_id, stage, channel FROM cert_expiry_alert_log WHERE tenant_name = $1', [normTenant(tenant)],
      )).rows.map(r => sentKey(r.cert_id, r.stage, r.channel)));

      const record = async (channel: AlertChannel, items: AlertItem[]) => {
        await db.query(
          `INSERT INTO cert_expiry_alert_log (tenant_name, cert_id, stage, channel, not_after)
           SELECT $1, x.cert_id, x.stage, $2, x.not_after
             FROM jsonb_to_recordset($3::jsonb) AS x(cert_id text, stage text, not_after timestamptz)
           ON CONFLICT DO NOTHING`,
          [normTenant(tenant), channel, JSON.stringify(items.map(i => ({ cert_id: i.cert.id, stage: i.stage, not_after: i.cert.notAfter })))]);
      };

      const out: { tenant: string; email?: ChannelOutcome; webhook?: ChannelOutcome } = { tenant };
      const forEmail = settings.emails.length ? pendingAlerts(view, sent, 'email') : [];
      if (forEmail.length) {
        out.email = await deliverEmail(tenant, settings.emails, forEmail, deps);
        if (out.email.ok) await record('email', forEmail);
      }
      const forWebhook = settings.webhookUrl && settings.secret ? pendingAlerts(view, sent, 'webhook') : [];
      if (forWebhook.length) {
        out.webhook = await deliverWebhook(tenant, settings.webhookUrl, settings.secret!, forWebhook, deps);
        if (out.webhook.ok) await record('webhook', forWebhook);
      }
      if (out.email || out.webhook) {
        // Keep the last outcome of a channel that had nothing to send this time.
        const last: LastRun = { ...(settings.lastRun || {}), at: now.toISOString() };
        if (out.email) last.email = out.email;
        if (out.webhook) last.webhook = out.webhook;
        await put(tenant, KEYS.lastRun, JSON.stringify(last));
      }
      return out;
    } finally {
      await db.query('SELECT pg_advisory_unlock(hashtext($1))', [lockKey]).catch(() => {});
    }
  } finally {
    db.release();
  }
}

export async function runAllTenants(deps: Deps = defaultDeps): Promise<RunResult[]> {
  const { rows } = await pool.query(
    `SELECT DISTINCT LOWER(tenant_name) AS tenant FROM tenant_settings WHERE key = $1 AND value = 'true'`, [KEYS.enabled]);
  const results: RunResult[] = [];
  for (const { tenant } of rows) {
    try { results.push(await runTenantAlerts(tenant, deps)); }
    catch (e: any) { console.error(`[certExpiryAlerts] ${tenant} failed:`, e?.message || e); }
  }
  // A certificate is long gone two years after its alert; keep the table small.
  await pool.query(`DELETE FROM cert_expiry_alert_log WHERE sent_at < now() - interval '2 years'`).catch(() => {});
  return results;
}

let timer: NodeJS.Timeout | null = null;
let running = false;

export function startCertExpiryAlertScheduler(): void {
  if (timer) return;
  const tick = async () => {
    if (running) return;
    running = true;
    try {
      for (const r of await runAllTenants()) {
        if ('skipped' in r) continue;
        for (const ch of ['email', 'webhook'] as const) {
          const o = r[ch];
          if (o) console.log(`[certExpiryAlerts] ${r.tenant} ${ch}: ${o.reported} certificate(s), ${o.ok ? 'sent' : `failed (${o.detail})`}`);
        }
      }
    } catch (e: any) {
      // The table is missing only before the first schema run; anything else is worth seeing.
      console.error('[certExpiryAlerts] check failed:', e?.message || e);
    } finally {
      running = false;
    }
  };
  setTimeout(tick, FIRST_CHECK_MS).unref();
  timer = setInterval(tick, CHECK_EVERY_MS);
  timer.unref();
  console.log('[certExpiryAlerts] started (hourly check)');
}
