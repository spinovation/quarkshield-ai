import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildChainHierarchy } from '../src/lib/pkiHierarchy';
import { SignatureReadiness, CertSignatureInfo } from '../src/lib/certSignature';
import { FipsStatus, FIPS_STATUS_LABEL } from '../src/lib/fipsAlgorithmStatus';
import { SEVERITY } from '../src/lib/certSignature';

// Build a CertSignatureInfo node with just the fields the hierarchy reads.
const node = (
  subject: string,
  status: FipsStatus,
  opts: Partial<CertSignatureInfo> = {}
): CertSignatureInfo => ({
  subject,
  issuer: opts.issuer ?? 'Issuer',
  signatureAlgorithm: opts.signatureAlgorithm ?? 'sha256WithRSAEncryption',
  signingKeyBits: opts.signingKeyBits ?? 2048,
  status,
  statusLabel: FIPS_STATUS_LABEL[status],
  pqSignature: opts.pqSignature ?? (status === 'pq_approved'),
  selfSigned: opts.selfSigned ?? false,
  rationale: opts.rationale ?? 'test',
});

// certSignature orders the chain LEAF → ROOT, so tests pass chains in that order.
const readiness = (chainLeafToRoot: CertSignatureInfo[], measured = true): SignatureReadiness => {
  const worst = chainLeafToRoot.reduce<FipsStatus>(
    (w, c) => (SEVERITY[c.status] > SEVERITY[w] ? c.status : w),
    'pq_approved'
  );
  return {
    measured,
    pqSignature: chainLeafToRoot.every((c) => c.pqSignature),
    anyPqSignature: chainLeafToRoot.some((c) => c.pqSignature),
    worstStatus: measured ? worst : 'unknown',
    statusLabel: FIPS_STATUS_LABEL[measured ? worst : 'unknown'],
    leafSignatureAlgorithm: chainLeafToRoot[0]?.signatureAlgorithm ?? 'unknown',
    summary: 'test',
    chain: chainLeafToRoot,
  };
};

test('a 3-node chain is ordered root → leaf with correct roles, depth and dependents', () => {
  // leaf → intermediate → root (self-signed), all RSA-2048 (acceptable)
  const sig = readiness([
    node('leaf.example', 'acceptable'),
    node('Intermediate CA', 'acceptable'),
    node('Root CA', 'acceptable', { selfSigned: true }),
  ]);
  const h = buildChainHierarchy(sig);
  assert.equal(h.measured, true);
  assert.equal(h.nodeCount, 3);
  assert.equal(h.rootSubject, 'Root CA');
  assert.deepEqual(h.nodes.map((n) => n.role), ['root', 'intermediate', 'leaf']);
  assert.deepEqual(h.nodes.map((n) => n.depth), [0, 1, 2]);
  // root has 2 certs below it, the leaf has none
  assert.deepEqual(h.nodes.map((n) => n.dependentsInChain), [2, 1, 0]);
});

test('a weak CA surfaces via the cert it signs (the intermediate), governing the chain', () => {
  // A weak root KEY is captured by the intermediate it signs (restricted); the
  // root's own self-signature is a trust anchor and is excluded.
  const sig = readiness([
    node('leaf.example', 'acceptable'),
    node('Intermediate CA', 'restricted'),            // signed by the weak root key
    node('Weak Root CA', 'restricted', { selfSigned: true, signingKeyBits: 1024 }),
  ]);
  const h = buildChainHierarchy(sig);
  const weak = h.nodes.filter((n) => n.isWeakestLink);
  assert.equal(weak.length, 1, 'exactly one weakest link');
  assert.equal(weak[0].role, 'intermediate', 'the signed intermediate, not the anchor');
  assert.equal(weak[0].status, 'restricted');
  assert.equal(h.weakestLinkDepth, 1);
  assert.equal(h.worstStatus, 'restricted');
  // the trust anchor is flagged and never the weakest link
  const root = h.nodes.find((n) => n.role === 'root')!;
  assert.equal(root.trustAnchor, true);
  assert.equal(root.isWeakestLink, false);
});

test('a self-signed trust anchor does NOT drag the chain down (cloudflare-style false disallowed)', () => {
  // Regression: GTS Root R4 is presented cross-signed (sha256WithRSA) but its own
  // key is EC P-384 — grading its self-signature yielded a bogus "disallowed" and
  // marked a well-configured endpoint as the worst case. The anchor must be excluded.
  const sig = readiness([
    node('cloudflare.com', 'approved', { signatureAlgorithm: 'ecdsa-with-SHA256' }),
    node('WE1', 'approved', { signatureAlgorithm: 'ecdsa-with-SHA384' }),
    node('GTS Root R4', 'disallowed', { selfSigned: true, signatureAlgorithm: 'sha256WithRSAEncryption', signingKeyBits: 384 }),
  ]);
  const h = buildChainHierarchy(sig);
  assert.equal(h.worstStatus, 'approved', 'anchor self-sig does not govern');
  assert.notEqual(h.nodes.find((n) => n.role === 'root')!.isWeakestLink, true);
  assert.equal(h.nodes.find((n) => n.role === 'root')!.trustAnchor, true);
});

test('on a severity tie the weakest link is the root-most GOVERNING node', () => {
  // 3 nodes all acceptable; the root is a trust anchor (excluded), so the
  // root-most governing node is the intermediate at depth 1.
  const sig = readiness([
    node('leaf.example', 'acceptable'),
    node('Intermediate CA', 'acceptable'),
    node('Root CA', 'acceptable', { selfSigned: true }),
  ]);
  const h = buildChainHierarchy(sig);
  const weakIdx = h.nodes.findIndex((n) => n.isWeakestLink);
  assert.equal(weakIdx, 1, 'root-most GOVERNING node wins the tie');
  assert.equal(h.weakestLinkDepth, 1);
  assert.equal(h.nodes[0].isWeakestLink, false, 'the trust anchor is not it');
});

test('a single self-signed certificate is graded (it is the leaf), not treated as an anchor', () => {
  const sig = readiness([node('self.example', 'acceptable', { selfSigned: true })]);
  const h = buildChainHierarchy(sig);
  assert.equal(h.nodeCount, 1);
  assert.equal(h.nodes[0].role, 'root');
  assert.equal(h.nodes[0].trustAnchor, false, 'a lone cert is the leaf, graded normally');
  assert.equal(h.nodes[0].dependentsInChain, 0);
  assert.equal(h.nodes[0].isWeakestLink, true);
  assert.equal(h.weakestLinkDepth, 0);
});

test('an unmeasured chain returns an honest empty hierarchy, never throws', () => {
  const sig = readiness([node('x', 'unknown')], false);
  const h = buildChainHierarchy(sig);
  assert.equal(h.measured, false);
  assert.equal(h.nodeCount, 0);
  assert.deepEqual(h.nodes, []);
  assert.equal(h.weakestLinkDepth, null);
  // null / undefined inputs are also safe
  assert.equal(buildChainHierarchy(null).measured, false);
  assert.equal(buildChainHierarchy(undefined).measured, false);
});

test('a fully PQ-signed chain is pq_approved end to end, weakest link still set', () => {
  const sig = readiness([
    node('leaf.example', 'pq_approved', { signatureAlgorithm: 'ML-DSA-65', pqSignature: true }),
    node('PQ Root CA', 'pq_approved', { signatureAlgorithm: 'ML-DSA-87', pqSignature: true, selfSigned: true }),
  ]);
  const h = buildChainHierarchy(sig);
  assert.equal(h.worstStatus, 'pq_approved');
  assert.equal(h.nodes.every((n) => n.pqSignature), true);
  assert.equal(h.nodes.filter((n) => n.isWeakestLink).length, 1);
  // root is a trust anchor (excluded), so the governing weakest link is the leaf at depth 1
  assert.equal(h.weakestLinkDepth, 1, 'root-most GOVERNING node on an all-equal chain');
});
