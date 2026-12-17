import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  certRowFromAgent, buildAgentInventory, expiryStatus, buildInventoryView, summarizeInventory, isPublicClientAuth,
} from '../src/lib/certInventory';

const FP = (c: string) => c.repeat(64);
const cert = (over: any = {}) => ({
  sha256: FP('a'), serial: '0a1b', subjectCn: 'portal.example.com', issuerCn: 'Example CA', dnsNames: ['portal.example.com'],
  sanCount: 1, extKeyUsage: ['serverAuth'], publicKeyAlgorithm: 'ECDSA', publicKeyBits: 256, spkiSha256: FP('b'),
  signatureOid: '1.2.840.10045.4.3.2', signingKeyBits: 256, notBefore: '2026-11-01T00:00:00Z', notAfter: '2027-01-30T00:00:00Z',
  isCa: false, selfSigned: false, publicTls: true, location: '/etc/nginx/ssl/portal.pem', ...over,
});
const CTX = { tenant: 'AcmeCorp', machineId: 'mach-1', hostname: 'web01' };
const inv = (over: any = {}) => ({ version: 1, certificates: [], services: [], ...over });

test('an agent certificate becomes a tenant-scoped row, graded by A1 and not by the agent', () => {
  const r = certRowFromAgent({ ...cert(), a1Status: 'pq_approved', pqSignature: true }, ' AcmeCorp ')!;
  assert.equal(r.id, `cert:acmecorp:${FP('a')}`);
  assert.equal(r.fingerprint256, Array(32).fill('AA').join(':'), 'same form as the public probe, so both find one row');
  assert.equal(r.signature_label, 'ecdsa-with-SHA256');
  assert.equal(r.pq_signature, false);
  assert.notEqual(r.a1_status, 'pq_approved');
});

test('an ML-DSA signature is recognised from its OID without a key size', () => {
  const r = certRowFromAgent(cert({ signatureOid: '2.16.840.1.101.3.4.3.18', signingKeyBits: 0 }), 't')!;
  assert.equal(r.signature_label, 'ML-DSA-65');
  assert.equal(r.a1_status, 'pq_approved');
  assert.equal(r.signing_key_bits, null);
});

test('a certificate without a common name is shown by its first DNS name', () => {
  assert.equal(certRowFromAgent(cert({ subjectCn: '' }), 't')!.subject_dn, 'portal.example.com');
});

test('malformed agent data is skipped or cleaned, never thrown', () => {
  for (const bad of [null, 5, 'x', [], {}, cert({ sha256: 'zz' }), cert({ sha256: FP('a') + 'a' }), cert({ sha256: 7 })]) {
    assert.equal(certRowFromAgent(bad, 't'), null);
  }
  assert.equal(certRowFromAgent(cert(), ''), null, 'no tenant, no row');
  const r = certRowFromAgent(cert({
    subjectCn: 'a\u0000b\n' + 'x'.repeat(5000), dnsNames: Array(500).fill('n.example.com').concat([{}]), sanCount: 'many',
    serial: 'nope', notAfter: 'soon', notBefore: {}, signingKeyBits: 1.5, publicKeyBits: -1, extKeyUsage: 'serverAuth', signatureOid: "1.2'; --",
  }), 't')!;
  assert.equal(r.subject_dn.length, 500);
  assert.ok(!/[\u0000-\u001f]/.test(r.subject_dn), 'PostgreSQL rejects NUL in text');
  assert.equal(r.san_dns.length, 100);
  assert.deepEqual([r.serial_number, r.not_after, r.not_before, r.signing_key_bits, r.public_key_bits, r.signature_oid], [null, null, null, null, null, null]);
  assert.deepEqual(r.ext_key_usage, []);
  for (const body of [{}, { assets: 'x', certificate_inventory: 5 }, { assets: [null, { certificate: 1 }], certificate_inventory: inv({ services: [null, 3, {}], certificates: [null] }) }]) {
    assert.equal(buildAgentInventory(body as any, CTX).sightings.length, 0);
  }
});

test('two copies on one host are two locations; the same file reported twice is one', () => {
  const r = buildAgentInventory({
    assets: [{ type: 'certificate', certificate: cert() }],
    certificate_inventory: inv({ certificates: [cert(), cert({ location: '/srv/copy.pem' })] }),
  }, CTX);
  assert.equal(r.certs.length, 1);
  assert.deepEqual(r.sightings.map(s => s.path).sort(), ['/etc/nginx/ssl/portal.pem', '/srv/copy.pem']);
  assert.ok(r.sightings.every(s => s.confidence === 'low' && s.machine_id === 'mach-1'));
});

test('only an upload with an inventory block is a full picture of the host', () => {
  const probe = { type: 'network_probe', path: 'DB.internal:5432', certificate: cert() };
  const r = buildAgentInventory({ assets: [probe] }, CTX);
  assert.equal(r.fullPicture, false);
  assert.equal(r.probedRefs.length, 1);
  assert.deepEqual([r.sightings[0].source, r.sightings[0].service], ['agent_probe', 'db.internal:5432']);
  assert.equal(buildAgentInventory({ assets: [{ type: 'certificate' }] }, CTX).fullPicture, false, 'older agent');
  assert.equal(buildAgentInventory({ certificate_inventory: inv() }, CTX).fullPicture, true);
});

test('confidence follows the live check, and a different served certificate is recorded too', () => {
  const svc = (liveCheck: string, extra: any = {}) => ({
    server: 'nginx', serverNames: ['portal.example.com'], listener: '*:443', configPath: '/etc/nginx/conf.d/p.conf',
    certPath: '/etc/nginx/ssl/portal.pem', keyPath: '/etc/nginx/ssl/portal.key', certificate: cert(), keyMatch: 'match', liveCheck, ...extra,
  });
  const one = (s: any) => buildAgentInventory({ certificate_inventory: inv({ services: [s] }) }, CTX).sightings;
  assert.deepEqual(one(svc('match')).map(s => [s.confidence, s.service]), [['high', 'portal.example.com:443']]);
  assert.equal(one(svc('unreachable'))[0].confidence, 'medium');
  assert.equal(one(svc('match', { serverNames: ['_'] }))[0].service, 'web01:443');
  const diff = one(svc('different', { served: cert({ sha256: FP('c') }) }));
  assert.deepEqual(diff.map(s => [s.cert_id.slice(-2), s.confidence, (s.detail as any).liveCheck]),
    [['aa', 'medium', 'different'], ['cc', 'medium', 'served_instead']]);
});

const NOW = new Date('2026-12-17T12:00:00Z');
const inDays = (d: number) => new Date(NOW.getTime() + d * 86400000);
test('expiry uses fixed days for long-lived certificates', () => {
  const st = (d: number) => expiryStatus(inDays(d - 365), inDays(d), NOW).status;
  assert.deepEqual([-1, 0, 1, 7, 8, 30, 31, 90, 91].map(st),
    ['expired', 'expired', 'critical', 'critical', 'warning', 'warning', 'upcoming', 'upcoming', 'ok']);
  assert.deepEqual(expiryStatus(null, null, NOW), { status: 'unknown', daysLeft: null });
  assert.equal(expiryStatus(null, inDays(20), NOW).status, 'warning', 'no start date: fixed days');
});

test('short-lived certificates are judged by the share of lifetime left', () => {
  const st = (life: number, left: number) => expiryStatus(inDays(left - life), inDays(left), NOW).status;
  assert.equal(st(6, 5), 'ok', 'a healthy 6-day certificate is not critical');
  assert.equal(st(6, 1), 'warning');
  assert.equal(st(6, 0.5), 'critical');
  assert.equal(st(90, 30), 'ok', 'a 90-day certificate is renewed at about 30 days');
  assert.equal(st(90, 20), 'warning');
  assert.equal(st(90, 8), 'critical');
  assert.equal(st(90, -1), 'expired');
});

const row = (id: string, left: number, over: any = {}) => ({
  id, fingerprint256: id, subject_dn: id, issuer_dn: 'CA', is_ca: false, ext_key_usage: ['serverAuth'], is_public_tls: true,
  not_before: inDays(left - 365), not_after: inDays(left), ...over,
});
const seen = (cert_id: string, over: any = {}) => ({ cert_id, source: 'agent', host: 'web01', path: '/x', confidence: 'low', seen_at: NOW, detail: null, ...over });

test('the view is worst first, with CA and stale certificates counted apart', () => {
  const v = buildInventoryView([
    row('ok', 200), row('expired', -3), row('soon', 5), row('gone', -50), row('ca', -5, { is_ca: true }), row('nowhere', -9),
    row('client', 60, { ext_key_usage: ['serverAuth', 'clientAuth'] }),
  ], [seen('ok'), seen('expired'), seen('soon', { source: 'agent_service' }), seen('gone', { seen_at: inDays(-20) }), seen('ca'), seen('client')], NOW);
  assert.deepEqual(v.map(c => c.id), ['expired', 'ca', 'soon', 'client', 'ok', 'gone'].sort((a, b) => v.findIndex(x => x.id === a) - v.findIndex(x => x.id === b)));
  assert.equal(v[v.length - 1].id, 'gone', 'a retired host does not look like an outage');
  assert.ok(!v.some(c => c.id === 'nowhere'), 'a certificate found nowhere is not listed');
  const s = summarizeInventory(v);
  assert.deepEqual([s.total, s.byStatus.expired, s.byStatus.critical, s.caCertificates, s.notSeenRecently, s.publicClientAuth, s.inUse], [4, 1, 1, 1, 1, 1, 1]);
  assert.deepEqual(v.filter(isPublicClientAuth).map(c => c.id), ['client']);
});

test('an old probe stays counted but asks for a new reading', () => {
  const v = buildInventoryView([row('p', -1), row('fresh', -1), row('fine', 200)], [
    seen('p', { source: 'probe', seen_at: inDays(-40) }), seen('fresh', { source: 'probe' }), seen('fine', { source: 'probe', seen_at: inDays(-40) }),
  ], NOW);
  const by = Object.fromEntries(v.map(c => [c.id, c]));
  assert.deepEqual([by.p.stale, by.p.issues], [false, ['recheck']]);
  assert.deepEqual(by.fresh.issues, []);
  assert.deepEqual(by.fine.issues, []);
});

test('service problems are surfaced', () => {
  const v = buildInventoryView([row('new', 300), row('old', 3)], [
    seen('new', { source: 'agent_service', detail: { liveCheck: 'different', keyMatch: 'mismatch', server: 'nginx' } }),
    seen('old', { source: 'agent_service', detail: { liveCheck: 'served_instead' } }),
  ], NOW);
  const by = Object.fromEntries(v.map(c => [c.id, c]));
  assert.deepEqual([by.new.issues, by.new.inUse], [['not_served', 'key_mismatch'], false]);
  assert.deepEqual([by.old.issues, by.old.inUse], [['served_instead'], true]);
  assert.equal(summarizeInventory(v).withIssues, 2);
});
