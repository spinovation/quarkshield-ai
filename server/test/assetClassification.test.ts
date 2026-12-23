// Agent finding → console verdict, for every algorithm name the agent emits
// (agent/auditor.go, agent/cert_detail.go) and the names sent by agents up to 2.3.4.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { classifyKeyAsset, isKeyAssetType, resolveKeySize } from '../src/utils/assetClassification';
import { classifyPurpose, isClassicallyWeak } from '../src/lib/threatGraph/cryptoPurpose';
import { isSystemAttributable } from '../src/lib/hostCryptoModules';
import { cbomComponent } from '../src/lib/cyclonedx';

type Case = [type: string, algorithm: string, keySize: number | undefined, agentVulnerable: boolean, agentRisk: string,
  vulnerable: boolean, risk: string, status: string, size: number | null, extra?: Record<string, unknown>];

const QV = 'Quantum Vulnerable', PQ = 'Post-Quantum Secure', NR = 'Needs Review';
const SLH = ['SHA2', 'SHAKE'].flatMap(h => ['128s', '128f', '192s', '192f', '256s', '256f'].map(p => `SLH-DSA-${h}-${p}`));
const PQ_NAMES = ['ML-KEM-512', 'ML-KEM-768', 'ML-KEM-1024', 'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87', ...SLH];
const KEY_TYPES = ['certificate', 'private_key', 'public_key', 'certificate_request'];
const ENCRYPTED = { status: NR, description: 'Encrypted private key — algorithm and size not determinable without the passphrase.' };
const NO_SIZE = { description: 'Quantum-vulnerable RSA rsa private key (encrypted — size not determinable).' };

const CASES: Case[] = [
  // Names the current agent emits
  ...KEY_TYPES.flatMap((t): Case[] => [
    [t, 'RSA', 2048, true, 'high', true, 'high', QV, 2048],
    [t, 'RSA', 1024, true, 'critical', true, 'critical', QV, 1024],
    [t, 'ECDSA', 384, true, 'high', true, 'high', QV, 384],
    [t, 'DSA', 2048, true, 'high', true, 'high', QV, 2048],
    [t, 'DSA', 1024, true, 'critical', true, 'critical', QV, 1024],
    [t, 'Ed25519', 256, true, 'high', true, 'high', QV, 256],
    [t, 'Ed448', 456, true, 'high', true, 'high', QV, 456],
    [t, 'X25519', 256, true, 'high', true, 'high', QV, 256],
    [t, 'X448', 448, true, 'high', true, 'high', QV, 448],
    [t, 'OID 1.2.643.7.1.1.1.1', undefined, true, 'high', true, 'high', QV, null],
    [t, 'Unknown', undefined, false, 'low', false, 'low', NR, null, { status: NR }],
    ...PQ_NAMES.map((a): Case => [t, a, undefined, false, 'secure', false, 'secure', PQ, null]),
  ]),
  ['certificate', 'RSA-3072', 3072, true, 'high', true, 'high', QV, 3072],
  ['certificate', 'ECDSA-256', 256, true, 'high', true, 'high', QV, 256],
  ['certificate', 'unknown', undefined, true, 'high', true, 'high', QV, null],
  ['algorithm', 'DH', 2048, true, 'high', true, 'high', QV, 2048],
  ['algorithm', 'DH', 1024, true, 'critical', true, 'critical', QV, 1024],
  ['private_key', 'Unknown (encrypted)', undefined, true, 'high', true, 'high', NR, null, ENCRYPTED],
  ['private_key', 'Unknown (encrypted)', 0, false, 'secure', true, 'high', NR, null, ENCRYPTED],
  ['private_key', 'RSA', undefined, true, 'high', true, 'high', QV, null, NO_SIZE],
  ['private_key', 'ECDSA', undefined, true, 'high', true, 'high', QV, null, NO_SIZE],
  ['private_key', 'DSA', undefined, true, 'high', true, 'high', QV, null, NO_SIZE],
  ['private_key', 'RSA', 0, true, 'high', true, 'high', QV, null],
  ['ssh_key', 'RSA', 3072, true, 'high', true, 'high', QV, 3072],
  ['ssh_key', 'RSA', 1024, true, 'critical', true, 'critical', QV, 1024],
  ['ssh_key', 'DSA', 1024, true, 'critical', true, 'critical', QV, 1024],
  ['ssh_key', 'ECDSA', 521, true, 'high', true, 'high', QV, 521],
  ['ssh_key', 'Ed25519', 256, true, 'high', true, 'high', QV, 256],
  ['ssh_key', 'sntrup761-x25519 (Hybrid)', 858, false, 'secure', false, 'secure', PQ, 858],
  ['ssh_key', 'ML-DSA', undefined, false, 'secure', false, 'secure', PQ, null],
  ['ssh_key', 'ML-DSA-65', undefined, false, 'secure', false, 'secure', PQ, null],
  ['ssh_key', 'SLH-DSA-SHA2-128s', undefined, false, 'secure', false, 'secure', PQ, null],
  ['ssh_key', 'Unknown', undefined, true, 'critical', true, 'critical', QV, null],
  // SSH key types the agent passes through by name
  ['ssh_key', 'sk-ssh-ed25519@openssh.com', undefined, true, 'medium', true, 'high', QV, 256],
  ['ssh_key', 'ecdsa-sha2-nistp384-cert-v01@openssh.com', undefined, true, 'medium', true, 'high', QV, 384],
  ['ssh_key', 'ssh-rsa-cert-v01@openssh.com', undefined, true, 'medium', true, 'high', QV, 2048],
  ['ssh_key', 'ssh-xmss@openssh.com', undefined, true, 'medium', false, 'secure', PQ, null],
  ['ssh_key', 'ssh-future@example.com', undefined, true, 'medium', true, 'medium', QV, null],
  // Agents up to 2.3.4
  ['private_key', 'ECDSA / ECDH', 256, true, 'high', true, 'high', QV, 256],
  ['certificate', 'Ed25519-2048', 2048, true, 'high', true, 'high', QV, 256],
  ['certificate', 'Ed25519', 2048, true, 'high', true, 'high', QV, 256],
  ['certificate', 'DSA-2048', 2048, true, 'high', true, 'high', QV, 2048],
  ['certificate', '0', 2048, true, 'high', true, 'high', QV, 2048],
  ['certificate', '0-2048', 2048, true, 'low', true, 'low', 'Trust Anchor (informational)', 2048, { status: 'Trust Anchor (informational)' }],
  ['certificate', 'Unknown', undefined, true, 'critical', true, 'critical', QV, null],
  // Hybrids, composites and pre-standard names
  ['certificate', 'MLDSA65-ECDSA-P256', undefined, false, 'secure', false, 'secure', PQ, null],
  ['certificate', 'ML-DSA-44-RSA2048', undefined, false, 'secure', false, 'secure', PQ, null],
  ['certificate', 'X25519MLKEM768', undefined, false, 'secure', false, 'secure', PQ, null],
  ['certificate', 'FALCON-512', undefined, false, 'secure', false, 'secure', PQ, null],
  ['certificate', 'FN-DSA-512', undefined, true, 'high', false, 'secure', PQ, null],
];

test('every agent algorithm name gets the right verdict and size', () => {
  for (const [type, algorithm, keySize, isVulnerable, riskLevel, ...want] of CASES) {
    const [vulnerable, risk, status, size, extra] = want;
    const raw = { type, algorithm, keySize, isVulnerable, riskLevel, status: isVulnerable ? QV : PQ, ...extra };
    const gotSize = resolveKeySize(raw);
    const v = classifyKeyAsset(raw, gotSize);
    assert.deepEqual([v.isVulnerable, v.riskLevel, v.status, gotSize], [vulnerable, risk, status, size],
      `${type} ${algorithm} ${keySize}`);
    assert.ok(v.recommendation && v.explainer);
    assert.equal(v.complianceViolations.length > 0, v.isVulnerable, `${type} ${algorithm}`);
  }
});

test('an unrecognized name keeps only valid agent values, and is never safe by omission', () => {
  const verdict = (raw: object) => {
    const v = classifyKeyAsset({ type: 'certificate', algorithm: 'Mystery', ...raw }, null);
    return [v.isVulnerable, v.riskLevel, v.status];
  };
  assert.deepEqual(verdict({}), [true, 'high', NR]);
  assert.deepEqual(verdict({ isVulnerable: 'no', riskLevel: '<b>', status: 'All good' }), [true, 'high', NR]);
  assert.deepEqual(verdict({ isVulnerable: true, riskLevel: 'secure', status: PQ }), [true, 'high', NR]);
  assert.deepEqual(verdict({ isVulnerable: true, riskLevel: 'medium', status: QV }), [true, 'medium', QV]);
  assert.deepEqual(verdict({ isVulnerable: false, riskLevel: 'secure', status: PQ }), [false, 'secure', PQ]);
  // Words that merely contain a family name are not that family.
  assert.deepEqual(verdict({ algorithm: 'SECURE-UNIVERSAL', isVulnerable: true, riskLevel: 'medium', status: QV }), [true, 'medium', QV]);
});

test('sizes of findings that are not keys keep their existing defaults', () => {
  const size = (type: string, algorithm: string) => resolveKeySize({ type, algorithm });
  assert.equal(size('keystore', 'OpenPGP (RSA/ECC keys)'), 2048);
  assert.equal(size('network_probe', 'X25519'), 256);
  assert.equal(size('config', 'Triple DES'), null);
  assert.equal(size('config', 'AES-128 / Symmetric Cipher'), null);
  // Previously 2048: "ECDSA" contains "DSA", so the curve default was never reached.
  assert.equal(size('network_probe', 'ECDSA'), 256);
  assert.equal(size('network_probe', 'X25519MLKEM768'), null);
});

test('only key-bearing types are classified by algorithm', () => {
  for (const t of [...KEY_TYPES, 'ssh_key', 'algorithm']) assert.ok(isKeyAssetType(t), t);
  for (const t of ['config', 'keystore', 'network_probe', 'package', undefined]) assert.ok(!isKeyAssetType(t), String(t));
});

test('key-exchange findings are filed as key establishment', () => {
  for (const [type, algorithm] of [['algorithm', 'DH'], ['public_key', 'X25519'], ['private_key', 'ML-KEM-768']]) {
    const { explainer } = classifyKeyAsset({ type, algorithm }, null);
    assert.equal(classifyPurpose({ type, name: 'file.pem', algorithm, explainer }), 'key_establishment', algorithm);
  }
});

test('modules downstream accept the new asset types', () => {
  const kind = (assetKind: string) => cbomComponent({ id: 'x', name: 'x', algorithm: 'RSA', keySize: 2048, isVulnerable: true, assetKind }).cryptoProperties;
  assert.equal(kind('public_key').relatedCryptoMaterialProperties.type, 'public-key');
  assert.equal(kind('certificate_request').assetType, 'related-crypto-material');
  assert.equal(kind('certificate_request').relatedCryptoMaterialProperties.type, 'public-key');
  assert.equal(kind('algorithm').assetType, 'algorithm');
  assert.ok(isSystemAttributable('public_key', '/etc/pki/app.pub'));
  assert.ok(isSystemAttributable('certificate_request', '/etc/pki/app.csr'));
});

test('post-quantum DSA names are not legacy DSA in the threat graph', () => {
  const weak = (algorithm: string) => isClassicallyWeak({ type: 'ssh_key', name: 'k', algorithm });
  assert.ok(weak('DSA') && weak('DSA-1024'));
  for (const a of ['ML-DSA-65', 'SLH-DSA-SHA2-128s', 'FN-DSA-512', 'ECDSA']) assert.ok(!weak(a), a);
});

test('ingest stores the new types with their verdict and never folds requests into the trust store', async (t) => {
  const { default: pool } = await import('../src/config/db');
  const { ingestTelemetry } = await import('../src/controllers/fleetController');
  const stored: any[][] = [];
  const query = async (sql: any, params: any[] = []) => {
    if (/INSERT INTO assets/.test(String(sql))) stored.push(params);
    const rows = /FROM fleet_tokens/.test(String(sql)) ? [{ id: 't', token: 't', tenant_name: 'acme', status: 'active' }] : [];
    return { rows, rowCount: rows.length } as any;
  };
  t.mock.method(pool, 'query', query as any);
  t.mock.method(pool, 'connect', (async () => ({ query, release() {} })) as any);

  const asset = (type: string, name: string, algorithm: string, keySize?: number) =>
    ({ type, name, path: `/etc/ssl/certs/${name}`, algorithm, keySize, isVulnerable: true, riskLevel: 'high', status: QV, description: name });
  const assets = [
    ...[1, 2, 3, 4, 5, 6].map(n => asset('certificate_request', `r${n}.csr`, 'RSA', 2048)),
    asset('public_key', 'app.pub', 'Ed25519', 256),
    asset('algorithm', 'dh.pem', 'DH', 1024),
    asset('ssh_key', 'id_ecdsa.pub', 'ECDSA', 256),
    asset('private_key', 'enc.key', 'Unknown (encrypted)'),
  ];
  let code = 200;
  const res: any = { locals: {}, status(c: number) { code = c; return this; }, json() { return this; } };
  await ingestTelemetry({ headers: { 'x-connector-token': 't' }, ip: '203.0.113.9', body: { hostname: 'web01', assets } } as any, res);

  assert.ok(code < 300, `status ${code}`);
  // type, key_size, is_vulnerable, risk_level, status
  const rows = stored.map(p => [p[1], p[4], p[6], p[7], p[8]]);
  assert.equal(rows.filter(r => r[0] === 'certificate_request').length, 6);
  assert.deepEqual(rows.slice(6), [
    ['public_key', 256, true, 'high', QV],
    ['algorithm', 1024, true, 'critical', QV],
    ['ssh_key', 256, true, 'high', QV],
    ['private_key', null, true, 'high', NR],
  ]);
});
