/**
 * Certificate expiry alerts.
 *
 * The run tests need a throwaway PostgreSQL database and are skipped without one:
 *   ALERT_TEST_DB=1 DB_HOST=... DB_PORT=... DB_DATABASE=... DB_USER=... npm test
 */
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'crypto';
import { InventoryCert } from '../src/lib/certInventory';
import {
  alertStage, pendingAlerts, sentKey, buildEmail, buildWebhookPayload, signWebhook, parseSettings, sampleItems,
  RECHECK_HEADING, MAX_EMAIL_ROWS,
} from '../src/lib/certExpiryAlerts';
import { postWebhook } from '../src/lib/alertWebhook';

const NOW = new Date('2027-03-01T12:00:00Z');
const cert = (over: Partial<InventoryCert> = {}): InventoryCert => ({
  id: 'cert:acme:aa', subject: 'CN=shop.acme.test', issuer: 'CN=Acme CA', names: ['shop.acme.test'], nameCount: 1,
  serial: '01', fingerprint: 'aa', isCa: false, selfSigned: false, keyAlgorithm: 'RSA', keyBits: 2048, signature: null,
  a1Status: 'unknown', publicTls: false, clientAuth: false, notBefore: '2026-03-01T00:00:00.000Z', notAfter: '2027-03-06T00:00:00.000Z',
  status: 'critical', daysLeft: 4, inUse: true, stale: false, lastSeen: NOW.toISOString(), managedBy: [], issues: [],
  locations: [{ source: 'agent_service', host: 'web01', path: '/etc/ssl/shop.pem', service: 'shop.acme.test:443', confidence: 'high',
    managedBy: null, lastSeen: NOW.toISOString(), stale: false, server: 'nginx', liveCheck: null, keyMatch: null, configPath: null }],
  ...over,
});

test('only certificates that need action are alerted', () => {
  assert.equal(alertStage(cert()), 'critical');
  assert.equal(alertStage(cert({ status: 'warning' })), 'warning');
  assert.equal(alertStage(cert({ status: 'expired' })), 'expired');
  assert.equal(alertStage(cert({ status: 'upcoming' })), null);
  assert.equal(alertStage(cert({ status: 'ok' })), null);
  assert.equal(alertStage(cert({ status: 'unknown' })), null);
  assert.equal(alertStage(cert({ isCa: true })), null, 'CA certificates');
  assert.equal(alertStage(cert({ stale: true })), null, 'a host that stopped reporting');
  assert.equal(alertStage(cert({ status: 'expired', inUse: false })), null, 'an expired file nothing serves');
  assert.equal(alertStage(cert({ status: 'critical', inUse: false })), 'critical', 'a file about to expire may still be needed');
});

test('a certificate is reported once per stage and channel, worst first', () => {
  const view = [cert({ id: 'w', status: 'warning' }), cert({ id: 'e', status: 'expired' }), cert({ id: 'c', status: 'critical' })];
  assert.deepEqual(pendingAlerts(view, new Set(), 'email').map(i => i.cert.id), ['e', 'c', 'w']);

  const sent = new Set([sentKey('c', 'critical', 'email'), sentKey('e', 'warning', 'email')]);
  assert.deepEqual(pendingAlerts(view, sent, 'email').map(i => i.cert.id), ['e', 'w'], 'e got worse since its warning');
  assert.deepEqual(pendingAlerts(view, sent, 'webhook').map(i => i.cert.id), ['e', 'c', 'w'], 'the webhook has its own record');
});

test('the email lists each group, flags unconfirmed use and old readings', () => {
  const items = pendingAlerts([
    cert({ id: 'e', status: 'expired', daysLeft: -3, subject: 'CN=old.acme.test' }),
    cert({ id: 'c' }),
    cert({ id: 'f', status: 'warning', daysLeft: 20, inUse: false, subject: 'CN=file.acme.test' }),
    cert({ id: 'p', status: 'expired', daysLeft: -9, issues: ['recheck'], lastSeen: '2027-01-02T00:00:00.000Z', subject: 'CN=probed.acme.test',
      locations: [{ ...cert().locations[0], source: 'probe', host: null, service: 'probed.acme.test:443' }] }),
  ], new Set(), 'email');
  const m = buildEmail('acme', items, 'https://console.example');

  assert.match(m.subject, /^\[QuarkShield\] Certificates: 2 expired, 1 expiring very soon, 1 expiring soon$/);
  assert.match(m.text, /Expired and still in use \(1\)\n- CN=old\.acme\.test\n {2}expired 3 days ago, 2027-03-06; shop\.acme\.test:443 on web01/);
  assert.match(m.text, /found on disk, use not confirmed/);
  const recheck = m.text.indexOf(RECHECK_HEADING);
  assert.ok(recheck > 0 && m.text.indexOf('CN=probed.acme.test') > recheck, 'an old reading is not listed as still in use');
  assert.match(m.text, /last read 2027-01-02; it may have been renewed since/);
  assert.match(m.text, /https:\/\/console\.example/);
});

test('certificate text cannot inject markup or extra lines', () => {
  const evil = cert({ subject: 'CN=<img src=x onerror=alert(1)>\r\nBcc: attacker@evil.test' });
  const m = buildEmail('acme"><script>', [{ stage: 'critical', cert: evil }], 'https://console.example');
  assert.ok(!m.html.includes('<img') && !m.html.includes('<script>'));
  assert.ok(!/[\r\n]Bcc:/.test(m.text) && !/[\r\n]/.test(m.subject));
});

test('a long list is cut with a count of the rest', () => {
  const many = Array.from({ length: MAX_EMAIL_ROWS + 7 }, (_, i) => ({ stage: 'warning' as const, cert: cert({ id: `c${i}`, status: 'warning' }) }));
  const m = buildEmail('acme', many, 'https://console.example');
  assert.match(m.text, /And 7 more\./);
  assert.match(m.subject, new RegExp(`${MAX_EMAIL_ROWS + 7} expiring soon`));
});

test('the webhook body is stable and its signature verifies', () => {
  const items = pendingAlerts([cert(), cert({ id: 'e', status: 'expired', daysLeft: -1 })], new Set(), 'webhook');
  const payload = buildWebhookPayload('acme', items, NOW);
  assert.equal(payload.type, 'quarkshield.certificate_expiry');
  assert.equal(payload.version, 1);
  assert.equal(payload.test, false);
  assert.deepEqual(payload.counts, { expired: 1, critical: 1, warning: 0 });
  assert.deepEqual(Object.keys(payload.certificates[0]).sort(),
    ['daysLeft', 'fingerprintSha256', 'inUse', 'issuer', 'issues', 'locations', 'managedBy', 'names', 'notAfter', 'serial', 'stage', 'subject']);

  const body = JSON.stringify(payload);
  const header = signWebhook('whsec_test', body, NOW);
  const [, t, v1] = /^t=(\d+),v1=([0-9a-f]{64})$/.exec(header)!;
  assert.equal(Number(t), Math.floor(NOW.getTime() / 1000));
  assert.equal(v1, crypto.createHmac('sha256', 'whsec_test').update(`${t}.${body}`).digest('hex'));
  assert.notEqual(signWebhook('other', body, NOW), header);
});

test('the test message uses example certificates only', () => {
  const m = buildEmail('acme', sampleItems(NOW), 'https://console.example', true);
  assert.match(m.subject, /^\[Test\] /);
  assert.match(m.text, /examples, not yours/);
  assert.ok(sampleItems(NOW).every(i => /example\.test/.test(i.cert.subject)));
  assert.equal(buildWebhookPayload('acme', sampleItems(NOW), NOW, true).test, true);
});

test('settings are checked before they are saved', () => {
  const ok = parseSettings({ enabled: true, emails: ' Ops@Acme.test, sec@acme.test ; ops@acme.test', webhookUrl: 'https://hooks.acme.test:8443/qs?x=1' });
  assert.ok(ok.ok);
  assert.deepEqual(ok.ok && ok.settings, { enabled: true, emails: ['ops@acme.test', 'sec@acme.test'], webhookUrl: 'https://hooks.acme.test:8443/qs?x=1' });
  assert.deepEqual(parseSettings({ enabled: false }), { ok: true, settings: { enabled: false, emails: [], webhookUrl: '' } });

  const bad = (input: any, pattern: RegExp) => { const r = parseSettings(input); assert.ok(!r.ok && pattern.test(r.error), JSON.stringify(r)); };
  bad({ emails: 'not-an-address' }, /not a valid email/);
  bad({ emails: 'a@b.test\r\nBcc: x@y.test' }, /not a valid email|at most/);
  bad({ emails: ['1@a.test', '2@a.test', '3@a.test', '4@a.test', '5@a.test', '6@a.test'] }, /at most 5/);
  bad({ webhookUrl: 'http://hooks.acme.test/x' }, /https/);
  bad({ webhookUrl: 'https://user:pw@hooks.acme.test/x' }, /user name or password/);
  bad({ webhookUrl: 'file:///etc/passwd' }, /https/);
  bad({ webhookUrl: 'not a url' }, /not a valid URL/);
});

test('the webhook sender refuses private, loopback and non-https addresses', async () => {
  for (const url of ['https://127.0.0.1/hook', 'https://10.0.0.5/hook', 'https://169.254.169.254/latest/meta-data', 'https://[::1]/hook', 'https://localhost/hook']) {
    const r = await postWebhook(url, '{}', 't=1,v1=x', 2000);
    assert.equal(r.ok, false, url);
    assert.match(r.detail, /Refused/, url);
  }
  assert.equal((await postWebhook('http://example.com/hook', '{}', 't=1,v1=x')).ok, false);
});

// ---- Against a real database ----------------------------------------------------------

const skip = process.env.ALERT_TEST_DB ? false : 'set ALERT_TEST_DB=1 and a throwaway database';
if (!skip) after(async () => { await (await import('../src/config/db')).default.end(); });

test('run: sends once per stage, retries a failed channel, respects off', { skip }, async () => {
  const { default: pool, initDb } = await import('../src/config/db');
  const { runTenantAlerts, runAllTenants, saveSettings, loadSettings } = await import('../src/lib/certExpiryAlertRunner');
  await initDb();

  const T = 'alerttest';
  const wipe = async () => {
    await pool.query(`DELETE FROM pki_certificates WHERE tenant_name IN ($1, 'othertenant')`, [T]);
    await pool.query(`DELETE FROM cert_expiry_alert_log WHERE tenant_name IN ($1, 'othertenant')`, [T]);
    await pool.query(`DELETE FROM tenant_settings WHERE LOWER(tenant_name) IN ($1, 'othertenant')`, [T]);
  };
  await wipe();

  let now = new Date('2027-03-01T12:00:00Z');
  const addCert = async (tenant: string, name: string, notAfter: string, source = 'agent_service') => {
    const id = `cert:${tenant}:${name}`;
    await pool.query(
      `INSERT INTO pki_certificates (id, tenant_name, fingerprint256, subject_dn, issuer_dn, is_ca, not_before, not_after)
       VALUES ($1, $2, $3, $4, 'CN=Test CA', false, '2026-01-01', $5)`, [id, tenant, name, `CN=${name}`, notAfter]);
    await pool.query(
      `INSERT INTO pki_cert_sightings (cert_id, source, source_ref, host, service, seen_at) VALUES ($1, $2, 'm1', 'web01', $3, $4)`,
      [id, source, `${name}:443`, now.toISOString()]);
  };
  await addCert(T, 'soon', '2027-03-21T00:00:00Z');      // warning
  await addCert(T, 'verysoon', '2027-03-04T00:00:00Z');  // critical
  await addCert(T, 'fine', '2028-03-01T00:00:00Z');      // ok
  await addCert(T, 'deadfile', '2027-02-01T00:00:00Z', 'agent'); // expired, not in use
  await addCert('othertenant', 'theirs', '2027-03-03T00:00:00Z');

  const mails: any[] = []; const hooks: any[] = [];
  let webhookUp = false;
  const deps = {
    sendEmail: async (m: any) => { mails.push(m); return { success: true }; },
    postWebhook: async (url: string, body: string, signature: string) => { hooks.push({ url, body: JSON.parse(body), signature }); return webhookUp ? { ok: true, detail: 'HTTP 200' } : { ok: false, detail: 'The webhook answered HTTP 503.' }; },
    now: () => now,
  };

  // Nothing happens until an admin saves settings.
  assert.deepEqual(await runTenantAlerts(T, deps), { tenant: T, skipped: 'off' });
  assert.deepEqual(await runAllTenants(deps), []);

  await saveSettings('AlertTest', { enabled: true, emails: ['ops@acme.test', 'sec@acme.test'], webhookUrl: 'https://hooks.acme.test/qs' }, 'whsec_abc');
  const stored = await loadSettings(T);
  assert.equal(stored.secret, 'whsec_abc');
  const raw = (await pool.query(`SELECT value FROM tenant_settings WHERE tenant_name = $1 AND key = 'cert_alert_webhook_secret'`, [T])).rows[0].value;
  assert.ok(!raw.includes('whsec_abc'), 'the secret is encrypted at rest');

  // First check: one email per recipient with both certificates; the webhook fails.
  const first: any = await runTenantAlerts(T, deps);
  assert.equal(first.email.ok, true);
  assert.equal(first.email.reported, 2);
  assert.equal(first.webhook.ok, false);
  assert.equal(mails.length, 2);
  assert.match(mails[0].text, /CN=verysoon[\s\S]*CN=soon/);
  assert.ok(!/CN=fine|CN=deadfile|CN=theirs/.test(mails[0].text), 'only this tenant, only what needs action');
  assert.equal((await loadSettings(T)).lastRun?.webhook?.ok, false);

  // Second check: email stays quiet, the webhook is retried and now succeeds.
  webhookUp = true;
  const second: any = await runTenantAlerts(T, deps);
  assert.equal(second.email, undefined);
  assert.equal(second.webhook.ok, true);
  assert.equal(mails.length, 2);
  assert.equal(hooks.length, 2);
  assert.deepEqual(hooks[1].body.certificates.map((c: any) => c.subject), ['CN=verysoon', 'CN=soon']);
  assert.match(hooks[1].signature, /^t=\d+,v1=[0-9a-f]{64}$/);
  const last = (await loadSettings(T)).lastRun!;
  assert.equal(last.webhook?.ok, true);
  assert.equal(last.email?.ok, true, 'the earlier email result is kept');

  // Third check: nothing new, nothing sent.
  assert.deepEqual(await runTenantAlerts(T, deps), { tenant: T });
  assert.equal(mails.length, 2);
  assert.equal(hooks.length, 2);

  // Time passes: "soon" becomes critical and is reported again; "verysoon" expires in use.
  now = new Date('2027-03-16T12:00:00Z');
  await pool.query(`UPDATE pki_cert_sightings SET seen_at = $1 WHERE cert_id LIKE $2`, [now.toISOString(), `cert:${T}:%`]);
  const later: any = (await runAllTenants(deps)).find((r: any) => r.tenant === T);
  assert.equal(later.email.reported, 2);
  assert.match(mails[2].subject, /1 expired, 1 expiring very soon/);

  // Two checks at once send once.
  now = new Date('2027-03-22T12:00:00Z'); // "soon" has now expired
  await pool.query(`UPDATE pki_cert_sightings SET seen_at = $1 WHERE cert_id LIKE $2`, [now.toISOString(), `cert:${T}:%`]);
  const before = mails.length;
  await Promise.all([runTenantAlerts(T, deps), runTenantAlerts(T, deps), runTenantAlerts(T, deps)]);
  assert.equal(mails.length - before, 2, 'one email per recipient, not per check');

  // Turned off: nothing more.
  await saveSettings(T, { enabled: false, emails: ['ops@acme.test'], webhookUrl: '' }, null);
  await addCert(T, 'another', '2027-03-25T00:00:00Z');
  assert.deepEqual(await runTenantAlerts(T, deps), { tenant: T, skipped: 'off' });

  await wipe();
});
