import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildProbeCertRows } from '../src/lib/pkiProbeIngest';
import { ChainCert, CertSignatureInfo, SignatureReadiness } from '../src/lib/certSignature';
import { rowsToPkiCerts } from '../src/lib/pkiCertRows';
import { buildPkiForest } from '../src/lib/pkiFleetHierarchy';

// A raw chain is linked leaf -> issuer via issuerCertificate; the self-signed
// root points at itself (same fingerprint), which stops the walk.
const raw = (fp: string, validTo: string | undefined, issuer?: ChainCert, ca?: boolean): ChainCert & { valid_to?: string; ca?: boolean } => {
  const c: any = { fingerprint256: fp, valid_to: validTo, ca };
  c.issuerCertificate = issuer || c; // self-ref => self-signed / anchor
  return c;
};

// The graded chain mirrors the raw chain by position (same leaf->anchor order).
const g = (subject: string, issuer: string, status: CertSignatureInfo['status'], selfSigned: boolean, pq = false, bits: number | null = 2048, label = 'sha256WithRSAEncryption'): CertSignatureInfo => ({
  subject, issuer, signatureAlgorithm: label, signingKeyBits: bits,
  status, statusLabel: status, pqSignature: pq, selfSigned, rationale: 'test',
});
const readiness = (chain: CertSignatureInfo[]): SignatureReadiness => ({
  measured: true, pqSignature: false, anyPqSignature: false, worstStatus: 'acceptable',
  statusLabel: 'acceptable', leafSignatureAlgorithm: chain[0]?.signatureAlgorithm || 'unknown',
  summary: 'test', chain,
});

test('a leaf->intermediate->self-signed-root chain yields 3 rows with correct roles', () => {
  const root = raw('RR', 'Jan 1 00:00:00 2035 GMT');
  const inter = raw('II', 'Jan 1 00:00:00 2030 GMT', root);
  const leaf = raw('LL', 'Jan 1 00:00:00 2027 GMT', inter);
  const rows = buildProbeCertRows(leaf, readiness([
    g('CN=leaf', 'CN=Inter', 'acceptable', false),
    g('CN=Inter', 'CN=Root', 'acceptable', false),
    g('CN=Root', 'CN=Root', 'acceptable', true),
  ]), { tenant: 'AcmeCorp' });

  assert.equal(rows.length, 3);
  assert.deepEqual(rows.map(r => r.roleAtSource), ['leaf', 'intermediate', 'trust_anchor']);
  assert.equal(rows[0].isCa, false, 'leaf is not a CA');
  assert.equal(rows[1].isCa, true, 'intermediate is a CA');
  assert.equal(rows[2].isCa, true, 'root is a CA');
  assert.equal(rows[2].isSelfSigned, true);
});

test('ids are tenant-prefixed and lowercased (two tenants never collide on the same cert)', () => {
  const r1 = buildProbeCertRows(raw('AB:CD', 'Jan 1 00:00:00 2030 GMT'), readiness([g('CN=x', 'CN=x', 'acceptable', true)]), { tenant: 'TenantA' });
  const r2 = buildProbeCertRows(raw('AB:CD', 'Jan 1 00:00:00 2030 GMT'), readiness([g('CN=x', 'CN=x', 'acceptable', true)]), { tenant: 'TenantB' });
  assert.equal(r1[0].id, 'cert:tenanta:abcd');
  assert.equal(r2[0].id, 'cert:tenantb:abcd');
  assert.notEqual(r1[0].id, r2[0].id);
});

test('the mapper NEVER grades — a1Status/pqSignature/label are copied from the graded chain', () => {
  const rows = buildProbeCertRows(raw('FF', 'Jan 1 00:00:00 2030 GMT'), readiness([
    g('CN=pq', 'CN=pq', 'pq_approved', true, true, null, 'ML-DSA-65'),
  ]), { tenant: 't' });
  assert.equal(rows[0].a1Status, 'pq_approved');
  assert.equal(rows[0].pqSignature, true);
  assert.equal(rows[0].signatureLabel, 'ML-DSA-65');
  assert.equal(rows[0].signingKeyBits, null);
});

test('explicit basicConstraints ca flag overrides chain-position inference', () => {
  // A leaf (index 0, not self-signed) that Node reports as ca:true is trusted as a CA.
  const leaf = raw('LL', 'Jan 1 00:00:00 2030 GMT', raw('RR', 'Jan 1 00:00:00 2035 GMT'), true);
  const rows = buildProbeCertRows(leaf, readiness([g('CN=leaf', 'CN=Root', 'acceptable', false), g('CN=Root', 'CN=Root', 'acceptable', true)]), { tenant: 't' });
  assert.equal(rows[0].isCa, true, 'explicit ca:true wins over leaf-position');
});

test('an unparseable validity date becomes null (never a guessed date)', () => {
  const rows = buildProbeCertRows(raw('FF', 'not a date'), readiness([g('CN=x', 'CN=x', 'acceptable', true)]), { tenant: 't' });
  assert.equal(rows[0].notAfter, null);
  const ok = buildProbeCertRows(raw('GG', 'Jan 2 03:04:05 2030 GMT'), readiness([g('CN=x', 'CN=x', 'acceptable', true)]), { tenant: 't' });
  assert.equal(ok[0].notAfter, new Date('Jan 2 03:04:05 2030 GMT').toISOString());
});

test('a cert with no fingerprint is skipped; empty tenant yields no rows', () => {
  const noFp: any = { fingerprint256: undefined };
  assert.equal(buildProbeCertRows(noFp, readiness([g('CN=x', 'CN=x', 'acceptable', true)]), { tenant: 't' }).length, 0);
  assert.equal(buildProbeCertRows(raw('FF', 'Jan 1 00:00:00 2030 GMT'), readiness([g('CN=x', 'CN=x', 'acceptable', true)]), { tenant: '' }).length, 0);
});

test('a lone self-signed cert is a root (not a trust_anchor label)', () => {
  const rows = buildProbeCertRows(raw('RR', 'Jan 1 00:00:00 2035 GMT'), readiness([g('CN=Root', 'CN=Root', 'acceptable', true)]), { tenant: 't' });
  assert.equal(rows[0].roleAtSource, 'root');
});

test('ingested rows round-trip through the forest engine into a linked hierarchy', () => {
  const root = raw('RR', 'Jan 1 00:00:00 2035 GMT');
  const inter = raw('II', 'Jan 1 00:00:00 2030 GMT', root);
  const leaf = raw('LL', 'Jan 1 00:00:00 2027 GMT', inter);
  const rows = buildProbeCertRows(leaf, readiness([
    g('CN=leaf.example', 'CN=Example Intermediate', 'acceptable', false),
    g('CN=Example Intermediate', 'CN=Example Root', 'acceptable', false),
    g('CN=Example Root', 'CN=Example Root', 'acceptable', true),
  ]), { tenant: 't' });

  // Reshape to the DB-row shape the read path uses, then build the forest.
  const forest = buildPkiForest(rowsToPkiCerts(rows.map(r => ({
    id: r.id, fingerprint256: r.fingerprint256, subject_dn: r.subjectDn, issuer_dn: r.issuerDn,
    subject_key_id: null, authority_key_id: null, is_ca: r.isCa, is_self_signed: r.isSelfSigned,
    signature_label: r.signatureLabel, signing_key_bits: r.signingKeyBits, not_after: r.notAfter,
    a1_status: r.a1Status, pq_signature: r.pqSignature,
  })), []));

  assert.equal(forest.measured, true);
  assert.equal(forest.readiness.roots, 1, 'the self-signed root is the single root');
  // DN linking (no AKI/SKI from a probe) must connect leaf -> inter -> root.
  const rootNode = forest.nodes.find(n => n.subjectDn === 'CN=Example Root')!;
  const rootBr = forest.blastRadius.find(b => b.caId === rootNode.id)!;
  assert.equal(rootBr.transitiveCerts, 2, 'root governs the intermediate + leaf');
});
