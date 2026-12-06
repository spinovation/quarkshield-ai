import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  classifySigningRole, buildSigningInventory, FORGERY_SENTENCE,
  SigningKeyGraded, SigningRole,
} from '../src/lib/signingRole';

// ---- classifySigningRole: role is derived, explainable, and never grades ----

const cls = (o: Partial<Parameters<typeof classifySigningRole>[0]>) =>
  classifySigningRole({ type: '', name: '', algorithm: 'RSA', ...o });

test('token/JWT and SAML names classify to token vs federation signing', () => {
  assert.equal(cls({ name: 'prod JWT signing key', purpose: 'code_or_data_signing' }).role, 'token_signing');
  assert.equal(cls({ name: 'okta JWKS kid-abc' }).role, 'token_signing');
  assert.equal(cls({ name: 'SAML IdP signing cert', type: 'certificate' }).role, 'federation_signing');
});

test('code / artifact / provenance / git signing are distinguished', () => {
  assert.equal(cls({ name: 'Authenticode cert', type: 'certificate' }).role, 'code_signing');
  assert.equal(cls({ name: 'cosign.key for containers' }).role, 'artifact_signing');
  assert.equal(cls({ name: 'in-toto layout key' }).role, 'provenance_signing');
  assert.equal(cls({ name: 'git commit signing key', path: '~/.gnupg' }).role, 'git_signing');
  assert.equal(cls({ name: 'GPG RPM package signing key' }).role, 'code_signing');
});

test('SSH host vs user/CA keys are split; ssh type alone is user_or_ca', () => {
  assert.equal(cls({ type: 'ssh_key', name: 'ssh_host_ed25519_key' }).role, 'ssh_host');
  assert.equal(cls({ type: 'ssh_key', name: 'id_ecdsa', purpose: 'ssh_authentication' }).role, 'ssh_user_or_ca');
  assert.equal(cls({ name: 'SSH CA', purpose: 'ssh_authentication' }).role, 'ssh_user_or_ca');
});

test('a generic KMS SIGN key becomes kms_sign_key (role depends on the consumer)', () => {
  const r = cls({ type: 'asymmetric_key', name: 'signing key 1', purpose: 'code_or_data_signing', source: 'cloud_kms' });
  assert.equal(r.role, 'kms_sign_key');
  assert.equal(r.confidence, 'medium');
});

test('non-signing assets are NOT signing keys (null): TLS cert, CA root, KEX', () => {
  assert.equal(cls({ type: 'certificate', name: 'www.example.com', purpose: 'tls_certificate' }).role, null, 'web TLS cert is axis #1');
  assert.equal(cls({ type: 'ca_root', name: 'Root CA', purpose: 'ca_trust_anchor' }).role, null, 'CA hierarchy is axis #2');
  assert.equal(cls({ name: 'ECDHE key share', purpose: 'key_establishment' }).role, null, 'KEX is HNDL, not signing');
  assert.equal(cls({ type: 'symmetric_key', name: 'AES-256', algorithm: 'AES', purpose: 'symmetric' }).role, null);
});

test('every classification records the rule that fired', () => {
  const r = cls({ name: 'JWT signer' });
  assert.ok(r.rule_id && r.rule_id !== 'none', 'a matched role names its rule');
  assert.equal(cls({ name: 'random blob', purpose: 'symmetric' }).rule_id, 'none');
});

// ---- buildSigningInventory: grouping, worst-first, honest headline/scope ----

const key = (id: string, role: SigningRole, status: SigningKeyGraded['status'], pq = false): SigningKeyGraded => ({
  id, name: id, algorithm: pq ? 'ML-DSA-65' : 'RSA', keyBits: pq ? null : 2048,
  status, pqSignature: pq, role, confidence: 'high', rule_id: 'test', source: 'endpoint',
});

test('empty inventory is honest and not "measured"', () => {
  const inv = buildSigningInventory([]);
  assert.equal(inv.measured, false);
  assert.equal(inv.totalKeys, 0);
  assert.match(inv.headline, /No internal signing keys/i);
});

test('keys group by role, worst status first, with forgeable counts', () => {
  const inv = buildSigningInventory([
    key('t1', 'token_signing', 'acceptable'),
    key('c1', 'code_signing', 'disallowed'),
    key('c2', 'code_signing', 'acceptable'),
    key('p1', 'provenance_signing', 'pq_approved', true),
  ]);
  assert.equal(inv.measured, true);
  assert.equal(inv.totalKeys, 4);
  assert.equal(inv.forgeableKeys, 3, 'the PQ provenance key is not forgeable');
  assert.equal(inv.pqKeys, 1);
  // code_signing group leads (contains the disallowed key = worst)
  assert.equal(inv.groups[0].role, 'code_signing');
  assert.equal(inv.groups[0].worstStatus, 'disallowed');
  assert.equal(inv.groups[0].keys[0].status, 'disallowed', 'worst key first within the group');
  assert.equal(inv.groups[0].forgeableCount, 2);
  assert.match(inv.headline, /Shor-forgeable/);
});

test('each key carries its role forgery sentence; scope note disclaims consumer counts', () => {
  const inv = buildSigningInventory([key('t1', 'token_signing', 'acceptable')]);
  assert.equal(inv.groups[0].keys[0].forgery, FORGERY_SENTENCE.token_signing);
  assert.match(inv.scopeNote, /consumer counts.*Phase 3|Phase 3.*consumer/i);
  assert.match(inv.scopeNote, /not yet/i);
});

test('an all-PQ inventory reports no forgeable keys', () => {
  const inv = buildSigningInventory([key('a', 'code_signing', 'pq_approved', true), key('b', 'token_signing', 'pq_approved', true)]);
  assert.equal(inv.forgeableKeys, 0);
  assert.match(inv.headline, /post-quantum signatures/i);
});
