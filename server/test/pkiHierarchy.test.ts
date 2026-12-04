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

test('the weakest link is the worst-severity node (a weak root), by depth', () => {
  // leaf RSA-2048 acceptable, root RSA-1024 restricted → root governs
  const sig = readiness([
    node('leaf.example', 'acceptable'),
    node('Intermediate CA', 'acceptable'),
    node('Weak Root CA', 'restricted', { selfSigned: true, signingKeyBits: 1024 }),
  ]);
  const h = buildChainHierarchy(sig);
  const weak = h.nodes.filter((n) => n.isWeakestLink);
  assert.equal(weak.length, 1, 'exactly one weakest link');
  assert.equal(weak[0].role, 'root');
  assert.equal(weak[0].status, 'restricted');
  assert.equal(h.weakestLinkDepth, 0);
  assert.equal(h.worstStatus, 'restricted');
});

test('on a severity tie the weakest link is the root-most node (a weak CA outranks a weak leaf)', () => {
  const sig = readiness([
    node('leaf.example', 'acceptable'),
    node('Intermediate CA', 'acceptable'),
    node('Root CA', 'acceptable', { selfSigned: true }),
  ]);
  const h = buildChainHierarchy(sig);
  const weakIdx = h.nodes.findIndex((n) => n.isWeakestLink);
  assert.equal(weakIdx, 0, 'root-most node wins the tie');
  assert.equal(h.weakestLinkDepth, 0);
});

test('a single self-signed certificate is its own root with no dependents', () => {
  const sig = readiness([node('self.example', 'acceptable', { selfSigned: true })]);
  const h = buildChainHierarchy(sig);
  assert.equal(h.nodeCount, 1);
  assert.equal(h.nodes[0].role, 'root');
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
  assert.equal(h.weakestLinkDepth, 0, 'root-most on an all-equal chain');
});
