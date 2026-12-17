/**
 * Probe-only uploads must add to a host's findings, never replace them.
 *
 * The handler tests need a throwaway PostgreSQL database and are skipped without one:
 *   PROBE_TEST_DB=1 DB_HOST=... DB_PORT=... DB_DATABASE=... DB_USER=... npm test
 */
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { isProbeOnlyUpload, supersededBy, tallyMachineRisk } from '../src/lib/probeUpload';

const probe = (path: string, extra: any = {}) =>
  ({ type: 'network_probe', name: `${path} - TLS Key Exchange`, path, algorithm: 'X25519', description: 'key exchange', ...extra });

test('only an upload made entirely of probe results is probe-only', () => {
  assert.equal(isProbeOnlyUpload([probe('a:443'), probe('b:443')]), true);
  assert.equal(isProbeOnlyUpload([probe('a:443'), { type: 'config' }]), false);
  assert.equal(isProbeOnlyUpload([]), false, 'a scan that found nothing');
  assert.equal(isProbeOnlyUpload([null]), false);
});

test('a new reading replaces only probe results of the same endpoint', () => {
  const old = supersededBy([probe('DB.example.com:443 ')]);
  assert.equal(old(probe('db.example.com:443')), true);
  assert.equal(old(probe('db.example.com:8443')), false);
  assert.equal(old({ type: 'certificate', path: 'db.example.com:443' }), false);
});

test('machine totals count only vulnerable findings', () => {
  const a = (risk_level: string, is_vulnerable = true) => ({ risk_level, is_vulnerable });
  assert.deepEqual(tallyMachineRisk([a('high'), a('medium'), a('critical', false)]), { total: 3, vulnerable: 2, riskScore: 20, riskLevel: 'high' });
  assert.deepEqual(tallyMachineRisk([]), { total: 0, vulnerable: 0, riskScore: 0, riskLevel: 'secure' });
  assert.equal(tallyMachineRisk(Array(9).fill(a('critical'))).riskScore, 100);
});

const skip = process.env.PROBE_TEST_DB ? false : 'set PROBE_TEST_DB=1 and a throwaway database';
if (!skip) after(async () => { await (await import('../src/config/db')).default.end(); });

test('handler: probes merge, scans replace', { skip }, async () => {
  const { default: pool, initDb } = await import('../src/config/db');
  const { ingestTelemetry } = await import('../src/controllers/fleetController');
  await initDb();
  const run = `probe-${Date.now()}`;
  await pool.query('INSERT INTO fleet_tokens (id, name, token, tenant_name) VALUES ($1, $1, $1, $1)', [run]);

  const send = async (assets: any[], extra: any = {}) => {
    const res: any = { locals: {}, code: 200, status(c: number) { this.code = c; return this; }, json(b: any) { this.body = b; return this; } };
    await ingestTelemetry({ headers: { 'x-connector-token': run }, ip: '203.0.113.9', body: { hostname: 'web01', os: 'linux', ip: '10.0.0.5', assets, ...extra } } as any, res);
    assert.equal(res.code, 201, JSON.stringify(res.body));
    return res.body;
  };
  const state = async () => {
    const m = (await pool.query('SELECT * FROM fleet_machines WHERE tenant_name = $1', [run])).rows;
    assert.equal(m.length, 1);
    const a = (await pool.query('SELECT name, path, type, is_vulnerable, risk_level FROM assets WHERE machine_id = $1 ORDER BY name', [m[0].id])).rows;
    // The stored totals must always describe the stored findings.
    const t = tallyMachineRisk(a);
    assert.deepEqual([m[0].asset_count, m[0].vulnerable_count, m[0].quantum_risk_score, m[0].risk_level], [t.total, t.vulnerable, t.riskScore, t.riskLevel]);
    return { m: m[0], names: a.map(r => r.name) };
  };
  const removed = async () => (await pool.query(`SELECT asset_name FROM fleet_drift_events WHERE tenant_name = $1 AND change_type = 'removed' ORDER BY asset_name`, [run])).rows.map(r => r.asset_name);

  // Five public CAs are folded into one finding: raw 7, stored 3.
  const scan = [
    { type: 'certificate', name: 'site.pem', algorithm: 'RSA', key_size: 1024, path: '/etc/nginx/site.pem' },
    { type: 'config', name: 'sshd_config', algorithm: 'RSA', path: '/etc/ssh/sshd_config' },
    ...[1, 2, 3, 4, 5].map(i => ({ type: 'certificate', name: `ca${i}`, algorithm: 'RSA', key_size: 4096, path: `/etc/ssl/certs/ca${i}.pem` })),
  ];
  await send(scan, { crypto_modules: { modules: [] } });
  const first = await state();
  assert.equal(first.names.length, 3);
  assert.equal(first.m.raw_asset_count, 7);

  const body = await send([probe('a.example.com:443'), probe('a.example.com:443', { name: 'a (Leaf Cert)' })], { ip: '' });
  let s = await state();
  assert.deepEqual(s.names.filter(n => !n.startsWith('a')), first.names, 'the host keeps its own findings');
  assert.equal(s.names.length, 5);
  assert.deepEqual([s.m.raw_asset_count, s.m.deduped_cert_count, s.m.ip], [9, first.m.deduped_cert_count, '10.0.0.5']);
  assert.deepEqual(s.m.crypto_modules, first.m.crypto_modules, 'a probe does not clear the module report');
  assert.equal(body.vulnerableCount, s.m.vulnerable_count);
  assert.deepEqual(await removed(), [], 'nothing is reported as removed');

  await send([probe('A.example.com:443')]);
  s = await state();
  assert.equal(s.names.length, 4, 'a repeated probe replaces the earlier reading');
  assert.equal(s.m.raw_asset_count, 8);
  assert.ok((await removed()).includes('a (Leaf Cert)'));

  await Promise.all([send([probe('b.example.com:443')]), send([probe('c.example.com:443')])]);
  assert.equal((await state()).names.length, 6, 'other endpoints are added, also when uploads overlap');

  await send(scan);
  s = await state();
  assert.deepEqual([s.names, s.m.raw_asset_count], [first.names, 7], 'a scan still replaces everything');

  await send([]);
  assert.deepEqual((await state()).names, [], 'an empty scan clears the host');

  await send([probe('a.example.com:443')]);
  assert.equal((await state()).m.raw_asset_count, 1);
});
