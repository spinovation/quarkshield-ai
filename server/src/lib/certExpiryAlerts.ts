/**
 * Certificate expiry alerts: which certificates to tell a tenant about, and what the
 * email and webhook say. No database or network here; see certExpiryAlertRunner.ts.
 *
 * A certificate is reported once per stage (warning, critical, expired) and per channel,
 * so a tenant hears about it up to three times, each time because it got worse. The
 * stages are the dashboard's own (certInventory.expiryStatus), so an alert and the
 * Certificate Inventory never disagree.
 */
import crypto from 'crypto';
import { InventoryCert } from './certInventory';

export type AlertStage = 'warning' | 'critical' | 'expired';
export type AlertChannel = 'email' | 'webhook';
export const STAGES: AlertStage[] = ['expired', 'critical', 'warning'];

export const MAX_RECIPIENTS = 5;
export const MAX_EMAIL_ROWS = 50;
export const MAX_WEBHOOK_ROWS = 200;

export interface AlertItem { stage: AlertStage; cert: InventoryCert }

export const sentKey = (certId: string, stage: string, channel: string) => `${certId}|${stage}|${channel}`;

/** The stage a certificate should be reported at, or null when it should not be. */
export function alertStage(c: InventoryCert): AlertStage | null {
  if (c.isCa || c.stale) return null; // CA certificates and hosts that went quiet are shown, not alerted
  if (c.status !== 'expired' && c.status !== 'critical' && c.status !== 'warning') return null;
  // An expired file that nothing serves is clutter, not an outage.
  if (c.status === 'expired' && !c.inUse) return null;
  return c.status;
}

/** Certificates this channel has not yet been told about at their current stage. */
export function pendingAlerts(view: InventoryCert[], sent: Set<string>, channel: AlertChannel): AlertItem[] {
  const out: AlertItem[] = [];
  for (const cert of view) {
    const stage = alertStage(cert);
    if (stage && !sent.has(sentKey(cert.id, stage, channel))) out.push({ stage, cert });
  }
  return out.sort((a, b) =>
    STAGES.indexOf(a.stage) - STAGES.indexOf(b.stage) ||
    Number(b.cert.inUse) - Number(a.cert.inUse) ||
    String(a.cert.notAfter).localeCompare(String(b.cert.notAfter)));
}

// ---- Wording ------------------------------------------------------------------------

const esc = (v: unknown) => String(v ?? '').replace(/[&<>"']/g, ch => `&#${ch.charCodeAt(0)};`);
/** Certificate fields come from whoever issued the certificate. Keep them on one line. */
const oneLine = (v: unknown, max = 160) => {
  const s = String(v ?? '').replace(/[\u0000-\u001f\u007f]+/g, ' ').trim();
  return s.length > max ? `${s.slice(0, max - 1)}…` : s;
};
const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? '' : 's'}`;
const day = (isoDate: string | null) => (isoDate ? isoDate.slice(0, 10) : 'unknown');

export const HEADING: Record<AlertStage, string> = {
  expired: 'Expired and still in use',
  critical: 'Expiring very soon',
  warning: 'Expiring soon',
};

export const RECHECK_HEADING = 'Check again: the last reading is old';

export function timeLeft(c: InventoryCert): string {
  if (c.daysLeft == null) return 'expiry unknown';
  if (c.daysLeft < 0) return `expired ${plural(-c.daysLeft, 'day')} ago`;
  if (c.daysLeft === 0) return 'expires today';
  return `${plural(c.daysLeft, 'day')} left`;
}

function whereFound(c: InventoryCert): string {
  const hosts = [...new Set(c.locations.map(l => l.host).filter(Boolean))] as string[];
  const services = [...new Set(c.locations.map(l => l.service).filter(Boolean))] as string[];
  const parts: string[] = [];
  if (services.length) parts.push(services.slice(0, 2).map(s => oneLine(s, 80)).join(', ') + (services.length > 2 ? ` and ${services.length - 2} more` : ''));
  if (hosts.length) parts.push(`on ${hosts.slice(0, 2).map(h => oneLine(h, 80)).join(', ')}${hosts.length > 2 ? ` and ${hosts.length - 2} more` : ''}`);
  if (!parts.length) parts.push('public endpoint');
  return parts.join(' ');
}

function notes(c: InventoryCert): string[] {
  const n: string[] = [];
  if (!c.inUse) n.push('found on disk, use not confirmed');
  if (c.issues.includes('recheck')) n.push(`last read ${day(c.lastSeen)}; it may have been renewed since`);
  if (c.issues.includes('not_served')) n.push('the service presents a different certificate');
  if (c.issues.includes('key_mismatch')) n.push('private key does not match');
  return n;
}

export interface Digest { subject: string; text: string; html: string }

/** One email for everything new, worst first. `test` marks a sample sent from settings. */
export function buildEmail(tenant: string, items: AlertItem[], consoleUrl: string, test = false): Digest {
  const count = (s: AlertStage) => items.filter(i => i.stage === s).length;
  const headline = STAGES.filter(s => count(s) > 0).map(s => `${count(s)} ${s === 'expired' ? 'expired' : s === 'critical' ? 'expiring very soon' : 'expiring soon'}`).join(', ');
  const subject = `${test ? '[Test] ' : ''}[QuarkShield] Certificates: ${headline || 'nothing to report'}`;
  const shown = items.slice(0, MAX_EMAIL_ROWS);
  const more = items.length - shown.length;

  const text: string[] = [];
  const html: string[] = [];
  if (test) {
    text.push('This is a test message. The certificates below are examples, not yours.', '');
    html.push('<p><b>This is a test message.</b> The certificates below are examples, not yours.</p>');
  }
  text.push(`Certificate expiry alert for ${oneLine(tenant, 80)}`, '');
  html.push(`<p>Certificate expiry alert for <b>${esc(oneLine(tenant, 80))}</b></p>`);

  // A certificate known only from an old reading of an endpoint may already be replaced,
  // so it is listed apart and never under "still in use".
  const old = (i: AlertItem) => i.cert.issues.includes('recheck');
  const groups: [string, AlertItem[]][] = [
    ...STAGES.map(stage => [HEADING[stage], shown.filter(i => i.stage === stage && !old(i))] as [string, AlertItem[]]),
    [RECHECK_HEADING, shown.filter(old)],
  ];
  for (const [heading, group] of groups) {
    if (!group.length) continue;
    text.push(`${heading} (${group.length})`);
    html.push(`<h3 style="margin:16px 0 6px">${esc(heading)} (${group.length})</h3><ul style="padding-left:18px;margin:0">`);
    for (const { cert } of group) {
      const subjectLine = oneLine(cert.subject);
      const when = `${timeLeft(cert)}, ${day(cert.notAfter)}`;
      const extra = notes(cert);
      text.push(`- ${subjectLine}`, `  ${when}; ${whereFound(cert)}${extra.length ? `; ${extra.join('; ')}` : ''}`);
      html.push(`<li style="margin-bottom:6px"><b>${esc(subjectLine)}</b><br>${esc(when)}; ${esc(whereFound(cert))}` +
        `${extra.length ? `<br><i>${esc(extra.join('; '))}</i>` : ''}</li>`);
    }
    text.push('');
    html.push('</ul>');
  }
  if (more > 0) {
    text.push(`And ${more} more. The Certificate Inventory lists all of them.`, '');
    html.push(`<p>And ${more} more. The Certificate Inventory lists all of them.</p>`);
  }
  const footer = 'Each certificate is reported once per stage: expiring soon, expiring very soon, and expired. ' +
    'Change or turn off these alerts in the Certificate Inventory.';
  text.push(`Open the Certificate Inventory: ${consoleUrl}`, '', footer);
  html.push(`<p><a href="${esc(consoleUrl)}">Open the Certificate Inventory</a></p><p style="color:#666;font-size:12px">${footer}</p>`);
  return { subject, text: text.join('\n'), html: html.join('\n') };
}

/** The webhook body. Stable field names; `version` changes only if a field is removed. */
export function buildWebhookPayload(tenant: string, items: AlertItem[], now: Date, test = false) {
  const shown = items.slice(0, MAX_WEBHOOK_ROWS);
  const counts = { expired: 0, critical: 0, warning: 0 };
  for (const i of items) counts[i.stage]++;
  return {
    type: 'quarkshield.certificate_expiry',
    version: 1,
    test,
    tenant,
    generatedAt: now.toISOString(),
    counts,
    truncated: items.length > shown.length,
    certificates: shown.map(({ stage, cert }) => ({
      stage,
      fingerprintSha256: cert.fingerprint,
      subject: cert.subject,
      issuer: cert.issuer,
      names: cert.names.slice(0, 20),
      serial: cert.serial,
      notAfter: cert.notAfter,
      daysLeft: cert.daysLeft,
      inUse: cert.inUse,
      managedBy: cert.managedBy,
      issues: cert.issues,
      locations: cert.locations.slice(0, 10).map(l => ({ source: l.source, host: l.host, service: l.service, path: l.path, lastSeen: l.lastSeen })),
    })),
  };
}

/**
 * Signature header for a webhook body: `t=<unix seconds>,v1=<hex HMAC-SHA256>` over
 * `<t>.<body>`. The receiver recomputes it with the shared secret and rejects old `t`.
 */
export function signWebhook(secret: string, body: string, now: Date): string {
  const t = Math.floor(now.getTime() / 1000);
  const mac = crypto.createHmac('sha256', secret).update(`${t}.${body}`).digest('hex');
  return `t=${t},v1=${mac}`;
}

export const newWebhookSecret = () => `whsec_${crypto.randomBytes(32).toString('hex')}`;

/** Example certificates for the "send a test" button. Never the tenant's own data. */
export function sampleItems(now: Date): AlertItem[] {
  const at = (days: number) => new Date(now.getTime() + days * 86_400_000).toISOString();
  const cert = (subject: string, days: number, status: AlertStage): InventoryCert => ({
    id: `sample:${subject}`, subject: `CN=${subject}`, issuer: 'CN=Example Issuing CA', names: [subject], nameCount: 1,
    serial: '00', fingerprint: '0'.repeat(64), isCa: false, selfSigned: false, keyAlgorithm: 'RSA', keyBits: 2048,
    signature: 'sha256WithRSAEncryption', a1Status: 'unknown', publicTls: false, clientAuth: false,
    notBefore: at(days - 365), notAfter: at(days), status, daysLeft: days, inUse: true, stale: false, lastSeen: now.toISOString(),
    managedBy: [], issues: [],
    locations: [{ source: 'agent_service', host: 'web01.example.test', path: '/etc/ssl/example.pem', service: `${subject}:443`,
      confidence: 'high', managedBy: null, lastSeen: now.toISOString(), stale: false, server: 'nginx', liveCheck: null, keyMatch: null, configPath: null }],
  });
  return [
    { stage: 'expired', cert: cert('shop.example.test', -2, 'expired') },
    { stage: 'critical', cert: cert('api.example.test', 5, 'critical') },
    { stage: 'warning', cert: cert('intranet.example.test', 21, 'warning') },
  ];
}

// ---- Settings -----------------------------------------------------------------------

export interface AlertSettings { enabled: boolean; emails: string[]; webhookUrl: string }

const EMAIL_RE = /^[^\s@<>,;]+@[^\s@<>,;]+\.[^\s@<>,;]+$/;

/** Check what a tenant admin typed. Returns the cleaned settings or one plain error. */
export function parseSettings(input: any): { ok: true; settings: AlertSettings } | { ok: false; error: string } {
  const rawEmails = Array.isArray(input?.emails) ? input.emails : String(input?.emails ?? '').split(/[,;\s]+/);
  const emails = [...new Set((rawEmails as unknown[]).map(e => String(e ?? '').trim().toLowerCase()).filter(Boolean))];
  if (emails.length > MAX_RECIPIENTS) return { ok: false, error: `Enter at most ${MAX_RECIPIENTS} email addresses.` };
  const bad = emails.find(e => e.length > 254 || !EMAIL_RE.test(e));
  if (bad) return { ok: false, error: `"${bad.slice(0, 80)}" is not a valid email address.` };

  const webhookUrl = String(input?.webhookUrl ?? '').trim();
  if (webhookUrl) {
    if (webhookUrl.length > 2000) return { ok: false, error: 'The webhook address is too long.' };
    let u: URL;
    try { u = new URL(webhookUrl); } catch { return { ok: false, error: 'The webhook address is not a valid URL.' }; }
    if (u.protocol !== 'https:') return { ok: false, error: 'The webhook address must start with https://.' };
    if (u.username || u.password) return { ok: false, error: 'Do not put a user name or password in the webhook address.' };
  }
  return { ok: true, settings: { enabled: input?.enabled !== false, emails, webhookUrl } };
}
