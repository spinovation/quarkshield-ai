import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildPkiForest, PkiCert } from '../src/lib/pkiFleetHierarchy';

// Fixture helper — a cert row already A1-graded upstream.
const cert = (o: Partial<PkiCert> & { id: string; subjectDn: string; issuerDn: string }): PkiCert => ({
  isCa: false, isSelfSigned: false, a1Status: 'acceptable', pqSignature: false,
  subjectKeyId: null, authorityKeyId: null, signatureLabel: 'sha256WithRSAEncryption',
  signingKeyBits: 2048, notAfter: null, hosts: [], services: [],
  ...o,
});

// A standard root → intermediate → leaf chain linked by AKI/SKI.
const rootInterLeaf = (): PkiCert[] => [
  cert({ id: 'root', subjectDn: 'CN=Root', issuerDn: 'CN=Root', isCa: true, isSelfSigned: true, subjectKeyId: 'KID_ROOT', a1Status: 'acceptable' }),
  cert({ id: 'inter', subjectDn: 'CN=Inter', issuerDn: 'CN=Root', isCa: true, subjectKeyId: 'KID_INT', authorityKeyId: 'KID_ROOT', a1Status: 'acceptable' }),
  cert({ id: 'leaf', subjectDn: 'CN=www.example.com', issuerDn: 'CN=Inter', authorityKeyId: 'KID_INT', a1Status: 'acceptable', hosts: ['m1'], services: ['svc1'], notAfter: '2027-03-01T00:00:00Z' }),
];

test('empty input is honest and not measured', () => {
  const f = buildPkiForest([]);
  assert.equal(f.measured, false);
  assert.equal(f.nodes.length, 0);
  assert.equal(f.readiness.totalCerts, 0);
});

test('AKI→SKI links a 3-cert chain with correct roles, depth and parents (high confidence)', () => {
  const f = buildPkiForest(rootInterLeaf());
  const n = Object.fromEntries(f.nodes.map(x => [x.id, x]));
  assert.equal(n.root.role, 'root');
  assert.equal(n.inter.role, 'intermediate');
  assert.equal(n.leaf.role, 'leaf');
  assert.deepEqual([n.root.depth, n.inter.depth, n.leaf.depth], [0, 1, 2]);
  assert.equal(n.inter.parentId, 'root');
  assert.equal(n.leaf.parentId, 'inter');
  assert.equal(n.inter.linkRule, 'aki-ski');
  assert.equal(n.inter.linkConfidence, 'high');
  assert.deepEqual(f.rootIds, ['root']);
});

test('issuer/subject DN linking is used when key IDs are absent, at medium confidence', () => {
  const certs: PkiCert[] = [
    cert({ id: 'root', subjectDn: 'CN=DNRoot', issuerDn: 'CN=DNRoot', isCa: true, isSelfSigned: true }),
    cert({ id: 'leaf', subjectDn: 'CN=app', issuerDn: 'CN=DNRoot', isCa: false }),
  ];
  const f = buildPkiForest(certs);
  const leaf = f.nodes.find(x => x.id === 'leaf')!;
  assert.equal(leaf.parentId, 'root');
  assert.equal(leaf.linkRule, 'dn');
  assert.equal(leaf.linkConfidence, 'medium', 'DN-only match is never silently promoted to high');
});

test('an orphan CA (no discovered parent, not self-signed) is flagged, never guessed', () => {
  const certs: PkiCert[] = [
    cert({ id: 'inter', subjectDn: 'CN=Orphan Inter', issuerDn: 'CN=Missing Root', isCa: true, authorityKeyId: 'KID_MISSING' }),
    cert({ id: 'leaf', subjectDn: 'CN=host', issuerDn: 'CN=Orphan Inter', isCa: false, authorityKeyId: 'KID_INT', subjectKeyId: null }),
  ];
  const f = buildPkiForest(certs);
  const inter = f.nodes.find(x => x.id === 'inter')!;
  assert.equal(inter.orphan, true, 'CA with no discovered parent = incomplete capture');
  assert.equal(inter.parentId, null);
  assert.equal(inter.role, 'intermediate');
  assert.equal(f.readiness.orphanCas, 1);
});

test('chain readiness excludes the self-signed root anchor (coherent with #1/#2 Phase 0)', () => {
  // Root grades disallowed in isolation (e.g. cross-signed anchor mislabel), but
  // it must not drag the governing leaf-chain verdict down.
  const certs = rootInterLeaf();
  certs[0].a1Status = 'disallowed'; // the self-signed root anchor
  const f = buildPkiForest(certs);
  const leaf = f.nodes.find(x => x.id === 'leaf')!;
  assert.notEqual(leaf.chainReadiness, 'disallowed', 'anchor self-sig excluded from governing chain');
  assert.equal(leaf.chainReadiness, 'acceptable');
});

test('a weak intermediate DOES govern the leaf chain (it is path-validated)', () => {
  const certs = rootInterLeaf();
  certs[1].a1Status = 'restricted'; // the intermediate
  const f = buildPkiForest(certs);
  const leaf = f.nodes.find(x => x.id === 'leaf')!;
  assert.equal(leaf.chainReadiness, 'restricted');
});

test('CA blast radius counts transitive certs, distinct hosts/services, earliest expiry', () => {
  const certs: PkiCert[] = [
    cert({ id: 'root', subjectDn: 'CN=R', issuerDn: 'CN=R', isCa: true, isSelfSigned: true, subjectKeyId: 'R' }),
    cert({ id: 'i1', subjectDn: 'CN=I1', issuerDn: 'CN=R', isCa: true, subjectKeyId: 'I1', authorityKeyId: 'R' }),
    cert({ id: 'l1', subjectDn: 'CN=l1', issuerDn: 'CN=I1', authorityKeyId: 'I1', hosts: ['m1', 'm2'], services: ['s1'], notAfter: '2027-05-01T00:00:00Z' }),
    cert({ id: 'l2', subjectDn: 'CN=l2', issuerDn: 'CN=I1', authorityKeyId: 'I1', hosts: ['m2', 'm3'], services: ['s2'], notAfter: '2027-02-01T00:00:00Z' }),
  ];
  const f = buildPkiForest(certs);
  const root = f.blastRadius.find(b => b.caId === 'root')!;
  assert.equal(root.directChildren, 1, 'root directly signed only the intermediate');
  assert.equal(root.transitiveCerts, 3, 'intermediate + 2 leaves');
  assert.equal(root.affectedHosts, 3, 'distinct m1,m2,m3');
  assert.equal(root.affectedServices, 2);
  assert.equal(root.earliestExpiry, '2027-02-01T00:00:00Z', 'the migration clock = soonest dependent expiry');
  assert.match(root.note, /coverage depends on|may be partial/i);
});

test('readiness rollup counts classical roots and worst status; A1 is the only grader', () => {
  const certs = rootInterLeaf();
  certs[0].pqSignature = false; certs[0].a1Status = 'acceptable'; // classical root
  const f = buildPkiForest(certs);
  assert.equal(f.readiness.roots, 1);
  assert.equal(f.readiness.classicalRoots, 1);
  assert.match(f.readiness.weakestLinkSummary, /Shor-forgeable/);
  assert.equal(f.readiness.byStatus['acceptable'], 3);
});

test('a PQ root reports no classical roots', () => {
  const certs = rootInterLeaf();
  certs[0].pqSignature = true; certs[0].a1Status = 'pq_approved'; certs[0].signatureLabel = 'ML-DSA-65';
  const f = buildPkiForest(certs);
  assert.equal(f.readiness.classicalRoots, 0);
  assert.match(f.readiness.weakestLinkSummary, /post-quantum signatures/i);
});

test('two tenants in one call do not cross-link (builder operates only on what it is given)', () => {
  // Isolation is enforced by the QUERY; the builder must not fabricate links
  // across certs that share nothing. Distinct DNs/KIDs → distinct forests.
  const f = buildPkiForest([
    cert({ id: 'rA', subjectDn: 'CN=RootA', issuerDn: 'CN=RootA', isCa: true, isSelfSigned: true, subjectKeyId: 'A' }),
    cert({ id: 'rB', subjectDn: 'CN=RootB', issuerDn: 'CN=RootB', isCa: true, isSelfSigned: true, subjectKeyId: 'B' }),
  ]);
  assert.equal(f.rootIds.length, 2);
  assert.ok(f.nodes.every(n => n.childIds.length === 0), 'no spurious cross-links');
});
