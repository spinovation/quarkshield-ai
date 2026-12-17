import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseHybridCurve } from '../src/controllers/pqcProxyController';

test('each group is labelled with its own classical half and ML-KEM size', () => {
  const label = (c: string) => { const r = parseHybridCurve(c); return [r.algorithm, r.keySize, r.isVulnerable]; };
  assert.deepEqual(label('X25519MLKEM768'), ['ML-KEM-768 + X25519 (Hybrid)', 768, false]);
  assert.deepEqual(label('SecP256r1MLKEM768'), ['ML-KEM-768 + P-256 (Hybrid)', 768, false]);
  assert.deepEqual(label('SecP384r1MLKEM1024'), ['ML-KEM-1024 + P-384 (Hybrid)', 1024, false]);
  assert.deepEqual(label('MLKEM1024'), ['ML-KEM-1024', 1024, false]);
  assert.equal(parseHybridCurve('X25519').isVulnerable, true);
});
