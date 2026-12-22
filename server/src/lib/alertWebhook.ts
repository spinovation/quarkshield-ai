/**
 * Send one signed JSON document to a tenant's webhook.
 *
 * The address is typed by a tenant admin, so the server must not be steered at its own
 * network: the host is resolved once, every address must be public, and the connection
 * goes to that checked address (see utils/ssrf). Redirects are not followed, the reply
 * body is not read, and only HTTPS is accepted.
 */
import https from 'https';
import net from 'net';
import { resolvePublicHost } from '../utils/ssrf';

export interface WebhookResult { ok: boolean; detail: string }

export async function postWebhook(url: string, body: string, signature: string, timeoutMs = 8000): Promise<WebhookResult> {
  let u: URL;
  try { u = new URL(url); } catch { return { ok: false, detail: 'The webhook address is not a valid URL.' }; }
  if (u.protocol !== 'https:') return { ok: false, detail: 'The webhook address must use https.' };
  const host = u.hostname.replace(/^\[|\]$/g, '');
  let address: string;
  try { address = await resolvePublicHost(host); }
  catch (e: any) { return { ok: false, detail: `Refused: ${e?.message || 'the host is not a public address'}.` }; }

  return new Promise<WebhookResult>(resolve => {
    let settled = false;
    const done = (r: WebhookResult) => { if (!settled) { settled = true; resolve(r); } };
    const req = https.request({
      host: address, servername: net.isIP(host) ? undefined : host, port: u.port ? Number(u.port) : 443,
      path: `${u.pathname}${u.search}`, method: 'POST', timeout: timeoutMs, rejectUnauthorized: true,
      headers: {
        Host: u.host, 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body),
        'User-Agent': 'QuarkShield-Alerts/1', 'X-QuarkShield-Event': 'certificate_expiry', 'X-QuarkShield-Signature': signature,
      },
    }, resp => {
      const status = resp.statusCode || 0;
      resp.resume();
      done(status >= 200 && status < 300 ? { ok: true, detail: `HTTP ${status}` } : { ok: false, detail: `The webhook answered HTTP ${status}.` });
    });
    req.on('timeout', () => { req.destroy(); done({ ok: false, detail: 'The webhook did not answer in time.' }); });
    req.on('error', e => done({ ok: false, detail: `Could not reach the webhook: ${e.message}.` }));
    req.end(body);
  });
}
