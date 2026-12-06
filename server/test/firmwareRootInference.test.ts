import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildFirmwareRootInference } from '../src/lib/roadmapReport';

// Differentiation axis #4 (firmware) interim: the inference is derived from the
// signing/CA inventory and MUST always be labeled inferred, never a measurement.

test('combines code-signing and CA-trust-anchor counts into the inferred root total', () => {
  const r = buildFirmwareRootInference(3, 2);
  assert.equal(r.codeSigningAssets, 3);
  assert.equal(r.caTrustAnchorAssets, 2);
  assert.equal(r.inferredRootAssets, 5, 'sum of the two inputs');
  assert.equal(r.inferred, true);
});

test('the honesty caveat ("not a measured firmware scan") is present on every path', () => {
  for (const [c, a] of [[0, 0], [5, 0], [0, 4], [7, 3]] as const) {
    const r = buildFirmwareRootInference(c, a);
    assert.match(r.caveat, /NOT a measured firmware scan/i);
    assert.match(r.caveat, /does not yet read/i);
    assert.equal(r.inferred, true, 'always inference, never a measurement');
    // never claims to read Secure Boot / TPM / silicon roots as fact
    assert.match(r.measuredSuccessor, /Phase 0.*agent-gated|agent-gated.*Phase 0/i);
  }
});

test('with assets present, the detail carries the SLH-DSA size + fused-root caveats', () => {
  const r = buildFirmwareRootInference(2, 1);
  assert.match(r.headline, /hardest to migrate/i);
  assert.match(r.detail, /SLH-DSA/);
  assert.match(r.detail, /7\.9 KB/);
  assert.match(r.detail, /Boot Guard|PSB/);
  assert.match(r.detail, /cannot be rotated/i);
});

test('with zero signing/CA assets there is nothing to infer, and it says so honestly', () => {
  const r = buildFirmwareRootInference(0, 0);
  assert.equal(r.inferredRootAssets, 0);
  assert.match(r.headline, /No code-signing or CA-trust-anchor keys/i);
  assert.match(r.detail, /Nothing to infer/i);
  // still labeled inferred and still carries the caveat (no false "clean" claim)
  assert.equal(r.inferred, true);
  assert.match(r.caveat, /NOT a measured firmware scan/i);
});
