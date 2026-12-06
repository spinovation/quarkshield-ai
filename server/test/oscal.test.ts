import test from 'node:test';
import assert from 'node:assert/strict';
import { buildSSP, buildPOAM, sspFileName, ProjectRecord, ControlRow, Posture, AssetRef } from '../src/lib/oscal';

const project: ProjectRecord = {
  id: 'proj-1',
  tenant_name: 'acme',
  name: 'Prod Boundary 01',
  framework: 'nist-800-171r3',
};

const controls: ControlRow[] = [
  { control_key: '03.05.02', control_id: '03.05.02', title: 'Authenticator Management',
    status: 'in_progress', owner: 'Jane Doe', percent_complete: 40, comments: 'migrating' },
  { control_key: '03.13.11', control_id: '03.13.11', title: 'Cryptographic Protection',
    status: 'non_compliant', owner: 'Sam Lee', target_date: '2027-03-01' },
  { control_key: '03.13.10', control_id: '03.13.10', title: 'Key Establishment',
    status: 'compliant' },
];

const posture: Posture = { total: 100, vulnerable: 12, byAlgo: [{ algo: 'RSA-2048', count: 50, vulnerable: 10 }] };
const assets: AssetRef[] = [{ name: 'server.key', algorithm: 'RSA-2048', path: '/etc/ssl/server.key', riskLevel: 'high' }];

const OSCAL_CORE_NS = 'http://csrc.nist.gov/ns/oscal';

test('SSP: implementation-status is a core OSCAL prop (default NIST namespace)', () => {
  const ssp = buildSSP(project, controls, posture)['system-security-plan'];
  const irs = ssp['control-implementation']['implemented-requirements'];
  const ir = irs[0];
  const status = ir.props.find((p: any) => p.name === 'implementation-status');
  assert.ok(status, 'implementation-status prop present');
  // Core ns is the default when ns is omitted — must NOT carry the QuarkShield ns.
  assert.ok(status.ns === undefined || status.ns === OSCAL_CORE_NS,
    `implementation-status must be core OSCAL, got ns=${status.ns}`);
  assert.ok(['implemented', 'partial', 'planned', 'alternative', 'not-applicable'].includes(status.value),
    `value ${status.value} must be a core implementation-status value`);
});

test('SSP: responsible party is a native responsible-roles assembly, not a prop', () => {
  const ssp = buildSSP(project, controls, posture)['system-security-plan'];
  const irs = ssp['control-implementation']['implemented-requirements'];
  const withOwner = irs[0];
  assert.ok(Array.isArray(withOwner['responsible-roles']), 'responsible-roles present when owner set');
  assert.equal(withOwner['responsible-roles'][0]['role-id'], 'control-owner');
  // The role must be declared in metadata.roles for the role-id to resolve.
  const roleIds = ssp.metadata.roles.map((r: any) => r.id);
  assert.ok(roleIds.includes('control-owner'), 'control-owner role declared in metadata');
  // No legacy responsible-party prop anywhere.
  for (const ir of irs) {
    for (const p of ir.props || []) {
      assert.notEqual(p.name, 'responsible-party', 'responsible-party prop must be gone');
    }
  }
});

test('SSP: a control without an owner omits responsible-roles', () => {
  const ssp = buildSSP(project, controls, posture)['system-security-plan'];
  const irs = ssp['control-implementation']['implemented-requirements'];
  const compliant = irs[2]; // 03.13.10, no owner
  assert.equal(compliant['responsible-roles'], undefined);
});

test('POA&M: includes import-ssp linking to the paired SSP file', () => {
  const poam = buildPOAM(project, controls, posture, assets)['plan-of-action-and-milestones'];
  assert.ok(poam['import-ssp'], 'import-ssp present');
  assert.equal(poam['import-ssp'].href, `./${sspFileName(project)}`);
  assert.equal(poam['import-ssp'].href, './oscal-ssp-prod-boundary-01.json');
  // system-id retained (OSCAL allows both import-ssp and system-id).
  assert.ok(poam['system-id'], 'system-id retained');
});

test('POA&M: open (non-compliant/in-progress) controls become poam-items with observations', () => {
  const poam = buildPOAM(project, controls, posture, assets)['plan-of-action-and-milestones'];
  assert.equal(poam['poam-items'].length, 2); // in_progress + non_compliant
  assert.equal(poam.observations.length, 2);
});

test('sspFileName matches the controller download slug', () => {
  assert.equal(sspFileName({ name: 'Prod Boundary 01' }), 'oscal-ssp-prod-boundary-01.json');
});
