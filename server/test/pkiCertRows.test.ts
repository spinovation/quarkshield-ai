import { test } from 'node:test';
import assert from 'node:assert/strict';
import { rowsToPkiCerts, PkiCertRow, PkiSightingRow } from '../src/lib/pkiCertRows';
import { buildPkiForest } from '../src/lib/pkiFleetHierarchy';

const row = (o: Partial<PkiCertRow>): PkiCertRow => ({
  id: 'cert:x', fingerprint256: 'x', subject_dn: 'CN=x', issuer_dn: 'CN=x',
  subject_key_id: null, authority_key_id: null, is_ca: false, is_self_signed: false,
  signature_label: null, signing_key_bits: null, not_after: null,
  a1_status: 'acceptable', pq_signature: false, ...o,
});

test('maps snake_case rows to camelCase PkiCert and coerces nullable booleans', () => {
  const [c] = rowsToPkiCerts([row({ id: 'cert:a', is_ca: null as any, is_self_signed: null as any, pq_signature: null as any })]);
  assert.equal(c.id, 'cert:a');
  assert.equal(c.isCa, false);
  assert.equal(c.isSelfSigned, false);
  assert.equal(c.pqSignature, false);
});

test('an unknown/invalid a1_status is NEVER guessed — it stays unknown', () => {
  assert.equal(rowsToPkiCerts([row({ a1_status: 'totally-bogus' })])[0].a1Status, 'unknown');
  assert.equal(rowsToPkiCerts([row({ a1_status: null })])[0].a1Status, 'unknown');
  assert.equal(rowsToPkiCerts([row({ a1_status: 'pq_approved' })])[0].a1Status, 'pq_approved');
});

test('a valid a1_status is passed through verbatim (mapper never grades)', () => {
  assert.equal(rowsToPkiCerts([row({ a1_status: 'disallowed' })])[0].a1Status, 'disallowed');
});

test('Date not_after is normalized to ISO; null stays null', () => {
  const d = new Date('2030-01-02T03:04:05.000Z');
  assert.equal(rowsToPkiCerts([row({ not_after: d })])[0].notAfter, d.toISOString());
  assert.equal(rowsToPkiCerts([row({ not_after: null })])[0].notAfter, null);
});

test('sightings aggregate to DISTINCT hosts/services per cert; none => empty (no fabricated count)', () => {
  const certs = [row({ id: 'cert:a' }), row({ id: 'cert:b' })];
  const sightings: PkiSightingRow[] = [
    { cert_id: 'cert:a', host: 'm1', service: 'web:443' },
    { cert_id: 'cert:a', host: 'm1', service: 'api:443' }, // dup host, new service
    { cert_id: 'cert:a', host: 'm2', service: 'web:443' }, // new host, dup service
  ];
  const mapped = rowsToPkiCerts(certs, sightings);
  const a = mapped.find(c => c.id === 'cert:a')!;
  const b = mapped.find(c => c.id === 'cert:b')!;
  assert.deepEqual([...a.hosts!].sort(), ['m1', 'm2']);
  assert.deepEqual([...a.services!].sort(), ['api:443', 'web:443']);
  assert.deepEqual(b.hosts, [], 'a cert with no sightings carries no hosts');
  assert.deepEqual(b.services, []);
});

test('end-to-end: mapped rows feed buildPkiForest and the blast radius counts the distinct hosts', () => {
  const rows: PkiCertRow[] = [
    row({ id: 'cert:root', subject_dn: 'CN=Root', issuer_dn: 'CN=Root', subject_key_id: 'AA', is_ca: true, is_self_signed: true, a1_status: 'acceptable' }),
    row({ id: 'cert:leaf', subject_dn: 'CN=leaf', issuer_dn: 'CN=Root', authority_key_id: 'AA', is_ca: false, is_self_signed: false, a1_status: 'acceptable' }),
  ];
  const sightings: PkiSightingRow[] = [
    { cert_id: 'cert:leaf', host: 'host-1', service: 'tls:443' },
    { cert_id: 'cert:leaf', host: 'host-2', service: 'tls:443' },
  ];
  const forest = buildPkiForest(rowsToPkiCerts(rows, sightings));
  assert.equal(forest.measured, true);
  const rootBr = forest.blastRadius.find(b => b.caId === 'cert:root')!;
  assert.ok(rootBr, 'the root CA has a blast radius entry');
  assert.equal(rootBr.transitiveCerts, 1, 'the leaf is a descendant of the root');
  assert.equal(rootBr.affectedHosts, 2, 'two distinct hosts carry the descendant leaf');
});

test('empty input yields an honest, not-measured forest', () => {
  const forest = buildPkiForest(rowsToPkiCerts([], []));
  assert.equal(forest.measured, false);
  assert.equal(forest.nodes.length, 0);
});
