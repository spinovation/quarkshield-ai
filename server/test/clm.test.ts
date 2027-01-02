/**
 * CLM authority rules and the audit chain.
 *
 * The attack cases come from agent/clm/testdata/vectors.json, which the Go tests
 * generate and also run (agent/clm/clm_test.go). Both implementations must agree on
 * every case: what is accepted, what is refused, and why.
 *
 * The database tests need a throwaway PostgreSQL database and are skipped without one:
 *   CLM_TEST_DB=1 DB_HOST=... DB_PORT=... DB_DATABASE=... DB_USER=... npm test
 */
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs';
import { execFileSync } from 'child_process';
import path from 'path';
import {
  canonical, parseCanonical, parseSigned, parsePublicKey, verifyGrant, verifyEnrollment, verifyApproverKey,
  checkGrantTime, checkGrantDevice, checkGrantSuccession, parseJob, checkJob, nameCovers, ClmError, Grant, Signed, kexGroupList,
} from '../src/lib/clmAuthority';
import { verifyRevocation, checkRevocationTime, REVOCATION_TYPE } from '../src/lib/clmAuthority';
import { verifyEmergency, checkEmergencyTime, EMERGENCY_TYPE } from '../src/lib/clmAuthority';
import { normalSerial, readCertToRevoke, parseRevocationResult, revocationTransition, parseConfirmResult, confirmTransition, confirmDelayMs, CONFIRM_GIVE_UP_MS } from '../src/lib/clmRevocations';
import crypto from 'crypto';
import { verifyChain, eventHash, GENESIS_HASH, ClmAuditExport, activityDetails } from '../src/lib/clmEvents';
import { verifyRequest, requestKeyId } from '../src/lib/clmDeviceAuth';
import { JOB_STEPS, stepRole } from '../src/lib/clmAuthority';
import { licenseState, parseLicenseInput, LicenseInputError, PLAN_DEFAULTS, NO_LICENSE, MAX_BINDINGS_CEILING } from '../src/lib/clmLicense';
import {
  JOB_STATES, JobState, OUTCOMES, cancellable, checkCsr, leasableStates, midSwitch, namesOutsideGrant, nextStep, parseResult,
  readIssuedChain, retryDelayMs, transition, eventForKind,
} from '../src/lib/clmJobs';
import {
  ARI_FRESH_MS, CANCEL_HOLD_MS, ScheduleFacts, Window, ariRenewAt, decideSchedule, holdUntil, nextWindowOpen, readInstalledCert, renewalDueAt, renewalTiming, windowOpen,
} from '../src/lib/clmSchedule';

interface Vectors {
  approver_public_key: string; helper_key_sha256: string; runner_key_sha256: string; now: string;
  cases: { name: string; expect: 'grant' | 'enrollment' | 'revocation' | 'emergency' | 'approver_key'; signed: Signed; valid: boolean; error?: string; time_error?: string }[];
  jobs: { name: string; job: string; emergency_order?: Signed; valid: boolean; error?: string }[];
  audit: { name: string; export: ClmAuditExport; valid: boolean; error?: string }[];
  helper_public_key: string;
  step_roles: Record<string, string>;
  requests: { name: string; method: string; path: string; query: string; body: string; now: string; valid: boolean; error?: string;
    headers: { content_digest: string; signature_input: string; signature: string } }[];
}
const V: Vectors = JSON.parse(fs.readFileSync(path.join(__dirname, '..', '..', 'agent', 'clm', 'testdata', 'vectors.json'), 'utf8'));
const approver = parsePublicKey(V.approver_public_key);
const now = new Date(V.now);

const outcome = (fn: () => void): string | null => {
  try { fn(); return null; } catch (e) {
    if (e instanceof ClmError) return e.message;
    throw e; // anything else is a bug, not a refusal
  }
};
const outcome_ = (fn: () => unknown): string | null => outcome(() => { fn(); });
const matches = (msg: string, want: string) => want.split('|').some(part => msg.includes(part));

const expectOutcome = (name: string, err: string | null, valid: boolean, want?: string) => {
  if (valid) assert.equal(err, null, `${name}: refused, but it is valid`);
  else {
    assert.notEqual(err, null, `${name}: ACCEPTED, but it must be refused`);
    assert.ok(matches(err!, want || ''), `${name}: refused for the wrong reason: ${err} (want ${want})`);
  }
};

let goodGrant: Grant | null = null;

test('signed objects: the server and the Go side agree on every shared case', () => {
  assert.ok(V.cases.length >= 40, 'the vector file looks truncated');
  for (const c of V.cases) {
    let timeErr: string | null = null;
    const err = outcome(() => {
      // Each case goes through JSON text, as an upload would.
      const signed = parseSigned(JSON.stringify(c.signed));
      if (c.expect === 'grant') {
        const g = verifyGrant(signed, approver);
        timeErr = outcome(() => checkGrantTime(g, now));
        if (c.name === 'good grant') goodGrant = g;
      } else if (c.expect === 'enrollment') verifyEnrollment(signed, approver);
      else if (c.expect === 'revocation') {
        const r = verifyRevocation(signed, approver);
        timeErr = outcome(() => checkRevocationTime(r, now));
      } else if (c.expect === 'emergency') {
        const e = verifyEmergency(signed, approver);
        timeErr = outcome(() => checkEmergencyTime(e, now));
      }
      else verifyApproverKey(signed);
    });
    expectOutcome(c.name, err, c.valid, c.error);
    if (c.valid && c.time_error) assert.ok(timeErr && matches(timeErr, c.time_error), `${c.name}: time check gave ${timeErr}`);
    if (c.valid && !c.time_error) assert.equal(timeErr, null, `${c.name}: time check refused it`);
  }
  assert.ok(goodGrant, 'the good grant was not accepted');
});

test('jobs are checked against the grant, and carry nothing of their own', () => {
  assert.ok(goodGrant);
  for (const c of V.jobs) {
    const err = outcome(() => {
      const job = parseJob(c.job);
      // An emergency job comes with the approver's order, checked like any signed object.
      const order = c.emergency_order ? verifyEmergency(parseSigned(JSON.stringify(c.emergency_order)), approver) : null;
      checkJob(job, goodGrant!, now, order);
    });
    expectOutcome(c.name, err, c.valid, c.error);
  }
  assert.ok(V.jobs.filter(c => c.emergency_order).length >= 10, 'the emergency job cases are missing');
});

test('audit chain: edits, removals and reordering are detected', () => {
  for (const c of V.audit) {
    const err = outcome(() => verifyChain(c.export));
    expectOutcome(c.name, err, c.valid, c.error);
  }
  // The hash is the one Go computes: recompute the first event of the good chain.
  const first = V.audit[0].export.events[0];
  assert.equal(first.prev_hash, GENESIS_HASH);
  assert.equal(eventHash(V.audit[0].export.tenant, first), first.hash);
});

test('device requests: a signature covers the method, path, query, body and time', () => {
  assert.ok(V.requests.length >= 20, 'the request cases are missing');
  const device = parsePublicKey(V.helper_public_key);
  for (const c of V.requests) {
    const headers = { contentDigest: c.headers.content_digest, signatureInput: c.headers.signature_input, signature: c.headers.signature };
    const err = outcome(() => {
      verifyRequest(device, { method: c.method, path: c.path, query: c.query, body: Buffer.from(c.body || '', 'base64') }, headers, new Date(c.now));
    });
    expectOutcome(c.name, err, c.valid, c.error);
  }
  const good = V.requests[0].headers;
  assert.equal(requestKeyId({ contentDigest: good.content_digest, signatureInput: good.signature_input, signature: good.signature }), V.helper_key_sha256);
  // A header that arrives twice is joined with ", " by Node; that form is refused.
  assert.ok(outcome(() => requestKeyId({ contentDigest: '', signatureInput: `${good.signature_input}, ${good.signature_input}`, signature: '' })));
});

test('a grant names its devices by role and tenant', () => {
  const g = goodGrant!;
  const other = 'f'.repeat(64);
  assert.equal(outcome(() => checkGrantDevice(g, 'examplecorp', 'helper', V.helper_key_sha256)), null);
  assert.equal(outcome(() => checkGrantDevice(g, 'examplecorp', 'runner', V.runner_key_sha256)), null);
  assert.ok(outcome(() => checkGrantDevice(g, 'examplecorp', 'helper', V.runner_key_sha256)), 'a runner key acted as the helper');
  assert.ok(outcome(() => checkGrantDevice(g, 'examplecorp', 'runner', V.helper_key_sha256)));
  assert.ok(outcome(() => checkGrantDevice(g, 'examplecorp', 'helper', other)));
  assert.ok(outcome(() => checkGrantDevice(g, 'othercorp', 'helper', V.helper_key_sha256)), 'another tenant used the grant');
  assert.ok(outcome(() => checkGrantDevice(g, 'examplecorp', 'admin', V.helper_key_sha256)));
});

test('an older grant cannot replace a newer one', () => {
  const g = goodGrant!; // version 3
  assert.equal(outcome(() => checkGrantSuccession(g, null)), null, 'first grant');
  assert.equal(outcome(() => checkGrantSuccession(g, { version: 3, bodySha256: g.bodySha256 })), null, 'same grant again');
  assert.equal(outcome(() => checkGrantSuccession(g, { version: 2, bodySha256: 'x' })), null, 'newer than the record');
  assert.match(outcome(() => checkGrantSuccession(g, { version: 4, bodySha256: 'x' })) || '', /older grant/);
  assert.match(outcome(() => checkGrantSuccession(g, { version: 3, bodySha256: 'x' })) || '', /different grant/);
});

test('wildcards cover exactly one label', () => {
  assert.equal(nameCovers('portal.example.com', 'portal.example.com'), true);
  assert.equal(nameCovers('*.example.com', 'a.example.com'), true);
  assert.equal(nameCovers('*.example.com', 'example.com'), false);
  assert.equal(nameCovers('*.example.com', 'a.b.example.com'), false);
  assert.equal(nameCovers('*.example.com', 'aexample.com'), false);
  assert.equal(nameCovers('portal.example.com', 'evil-portal.example.com'), false);
});

test('canonical form has one spelling', () => {
  assert.equal(canonical({ b: 1, a: [true, null, 'x'], c: { z: 0.5, y: 'é"\\\n' } }), '{"a":[true,null,"x"],"b":1,"c":{"y":"\\u00e9\\"\\\\\\u000a","z":0.5}}');
  assert.equal(canonical('\u{1F512}'), '"\\ud83d\\udd12"', 'characters outside the basic plane are written as a pair');
  for (const bad of [-1, 1.5e21, 1e-7, NaN, Infinity, -0, 1234567890, 0.1234567]) {
    assert.ok(outcome(() => canonical(bad)), `number ${bad} was accepted`);
  }
  assert.ok(outcome(() => canonical('\ud800')), 'half of a character pair was accepted');
  assert.ok(outcome(() => canonical(undefined)));
  for (const bad of ['{"a":1,"a":2}', '{"b":1,"a":2}', '{ "a":1}', '{"a":1.0}', '{"a":"é"}', '[1]', '{"a":1}\n', '{"__proto__":1,"a":2']) {
    assert.ok(outcome(() => parseCanonical(Buffer.from(bad))), `${bad} was accepted as canonical`);
  }
  assert.deepEqual(parseCanonical(Buffer.from('{"a":1,"b":"x"}')), { a: 1, b: 'x' });
  // A field named like a built-in must not slip past the unknown-field check.
  assert.ok(Object.prototype.hasOwnProperty.call(parseCanonical(Buffer.from('{"__proto__":1}')), '__proto__'));
});

// ---- Against a real database ----------------------------------------------------------

test('job steps: each belongs to one kind of device, as on the Go side', () => {
  assert.deepEqual(Object.keys(V.step_roles).sort(), [...JOB_STEPS].sort());
  for (const s of JOB_STEPS) assert.equal(stepRole(s), V.step_roles[s], s);
  // Only the runner orders, and it never does anything else.
  assert.deepEqual(leasableStates('runner'), ['KEY_READY', 'ORDERED']);
  assert.deepEqual(leasableStates('helper'), ['SCHEDULED', 'ISSUED', 'DEPLOYED', 'VERIFIED']);
});

test('job states: a job only moves forward one step at a time', () => {
  const happy: [JobState, typeof JOB_STEPS[number], JobState][] = [
    ['SCHEDULED', 'GENERATE_KEY_AND_CSR', 'KEY_READY'], ['KEY_READY', 'ORDER', 'ISSUED'], ['ORDERED', 'ORDER', 'ISSUED'],
    ['ISSUED', 'DEPLOY', 'DEPLOYED'], ['DEPLOYED', 'VERIFY', 'VERIFIED'], ['VERIFIED', 'CLEANUP', 'CLOSED'],
  ];
  for (const [from, step, to] of happy) {
    const r = transition(from, step, 'done');
    assert.equal(r.state, to);
    assert.equal(r.active, to !== 'CLOSED');
    assert.ok(r.resetAttempts && !r.keepLease && r.event);
  }
  // Every state and step that is not the pending one is refused, for every outcome.
  for (const state of JOB_STATES) for (const step of JOB_STEPS) for (const outcome of OUTCOMES) {
    if (nextStep(state) === step) continue;
    assert.ok(outcome_(() => transition(state, step, outcome)), `${state} accepted ${step} ${outcome}`);
  }
  // The runner reports that the order is placed and keeps its lease.
  assert.deepEqual([transition('KEY_READY', 'ORDER', 'progress').state, transition('KEY_READY', 'ORDER', 'progress').keepLease], ['ORDERED', true]);
  assert.equal(transition('ORDERED', 'ORDER', 'progress').event, '');
  // A retry waits and then continues where it was.
  const w = transition('ORDERED', 'ORDER', 'retry');
  assert.deepEqual([w.state, w.resumeState, w.active], ['RETRY_WAIT', 'ORDERED', true]);
  // Before the switch a step may fail outright, and the binding is free again.
  assert.deepEqual([transition('SCHEDULED', 'GENERATE_KEY_AND_CSR', 'failed').state, transition('KEY_READY', 'ORDER', 'failed').active], ['FAILED', false]);
  // From the switch on, the helper must say where the host stands.
  for (const [state, step] of [['ISSUED', 'DEPLOY'], ['DEPLOYED', 'VERIFY'], ['VERIFIED', 'CLEANUP']] as const) {
    assert.match(outcome_(() => transition(state, step, 'failed')) || '', /cannot simply fail/);
    assert.equal(transition(state, step, 'needs_attention').active, true, 'a job that needs a person keeps the binding blocked');
  }
  for (const [state, step] of [['DEPLOYED', 'VERIFY'], ['VERIFIED', 'CLEANUP']] as const) {
    assert.match(outcome_(() => transition(state, step, 'retry')) || '', /half done/);
  }
  assert.deepEqual([transition('ISSUED', 'DEPLOY', 'rolled_back').state, transition('DEPLOYED', 'VERIFY', 'rolled_back').active], ['ROLLED_BACK', false]);
  assert.ok(outcome_(() => transition('VERIFIED', 'CLEANUP', 'rolled_back')));
  assert.ok(outcome_(() => transition('KEY_READY', 'ORDER', 'rolled_back')));
  assert.ok(outcome_(() => transition('KEY_READY', 'ORDER', 'needs_attention')));
  // A device that refuses a job stops it for a person to look at.
  for (const [from] of happy) assert.equal(transition(from, nextStep(from)!, 'refused').state, 'NEEDS_ATTENTION');
  // Cancelling is possible only before the switch.
  assert.deepEqual(JOB_STATES.filter(cancellable), ['SCHEDULED', 'KEY_READY', 'ORDERED', 'ISSUED', 'RETRY_WAIT', 'NEEDS_ATTENTION']);
  assert.deepEqual(JOB_STATES.filter(midSwitch), ['DEPLOYED', 'VERIFIED']);
  // Waits double, respect what the CA asked for, and stop at a day.
  assert.deepEqual([retryDelayMs(1), retryDelayMs(2), retryDelayMs(3), retryDelayMs(1, 900), retryDelayMs(40), retryDelayMs(1, NaN)],
    [60000, 120000, 240000, 900000, 86400000, 60000]);
});

test('job results: only known fields and shapes are read', () => {
  assert.deepEqual(parseResult({ step: 'ORDER', outcome: 'retry', retry_after_seconds: 30, error_code: 'rate_limited', message: 'slow\ndown\u0007' }),
    { step: 'ORDER', outcome: 'retry', retryAfterSeconds: 30, errorCode: 'rate_limited', message: 'slow down' });
  for (const bad of [null, [], 'x', {}, { step: 'ROLLBACK', outcome: 'done' }, { step: 'ORDER', outcome: 'ok' }, { step: 'ORDER', outcome: 'done', command: 'rm' },
    { step: 'ORDER', outcome: 'done', certificate_pem: 5 }, { step: 'DEPLOY', outcome: 'done', fingerprint_sha256: 'ABC' },
    { step: 'ORDER', outcome: 'retry', retry_after_seconds: 1.5 }, { step: 'ORDER', outcome: 'retry', retry_after_seconds: 999999 },
    { step: 'ORDER', outcome: 'failed', error_code: 'Has Spaces' }, { step: 'ORDER', outcome: 'done', private_key_pem: 'x' }]) {
    assert.ok(outcome_(() => parseResult(bad)), `accepted ${JSON.stringify(bad)}`);
  }
  const csr = '-----BEGIN CERTIFICATE REQUEST-----\nMIIB\n-----END CERTIFICATE REQUEST-----\n';
  assert.equal(checkCsr(csr), csr);
  for (const bad of [undefined, '', 'MIIB', csr.replace(/REQUEST/g, 'PRIVATE KEY'), '-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----\n' + csr, 'x'.repeat(20000)]) {
    assert.ok(outcome_(() => checkCsr(bad)), 'a signing request was accepted that is not one');
  }
  for (const bad of [undefined, '', 'hello', '-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n',
    '-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n']) {
    assert.ok(outcome_(() => readIssuedChain(bad, new Date())), 'a chain was accepted that is not one');
  }
  assert.deepEqual(namesOutsideGrant('DNS:portal.example.com, DNS:WWW.example.com', ['portal.example.com', 'www.example.com']), []);
  assert.deepEqual(namesOutsideGrant('DNS:portal.example.com, DNS:evil.example.net', ['portal.example.com']), ['DNS:evil.example.net']);
  assert.deepEqual(namesOutsideGrant('DNS:portal.example.com, IP Address:10.0.0.5', ['portal.example.com']), ['IP Address:10.0.0.5']);
  assert.deepEqual(namesOutsideGrant('DNS:a.example.com', ['*.example.com']), ['DNS:a.example.com'], 'a wildcard grant covers the wildcard name only');
  assert.deepEqual(namesOutsideGrant(undefined, ['portal.example.com']), ['(no names)']);
});

// ---- The CLM license ----

test('license: the state follows the stored status and the end date', () => {
  const now = new Date('2027-01-10T00:00:00Z');
  const later = new Date('2027-02-01T00:00:00Z'), earlier = new Date('2027-01-09T23:59:59Z');
  assert.equal(licenseState(null, now), 'none');
  assert.equal(licenseState(undefined, now), 'none');
  assert.equal(licenseState({ status: 'active', expires_at: later }, now), 'active');
  assert.equal(licenseState({ status: 'active', expires_at: earlier }, now), 'expired');
  assert.equal(licenseState({ status: 'active', expires_at: now }, now), 'expired', 'the end instant itself is outside the license');
  assert.equal(licenseState({ status: 'suspended', expires_at: later }, now), 'suspended');
  assert.equal(licenseState({ status: 'revoked', expires_at: later }, now), 'revoked');
  assert.equal(licenseState({ status: 'suspended', expires_at: earlier }, now), 'suspended');
  // A status this code does not know never counts as active.
  assert.equal(licenseState({ status: 'ACTIVE', expires_at: later }, now), 'revoked');
  assert.equal(licenseState({ status: '', expires_at: later }, now), 'revoked');
});

test('license: a grant request is read strictly and filled from the plan', () => {
  const now = new Date('2027-01-10T12:00:00Z');
  const day = 24 * 3600 * 1000;
  const pilot = parseLicenseInput({ plan: 'pilot' }, null, now);
  assert.deepEqual({ b: pilot.maxBindings, d: pilot.maxDevices }, { b: PLAN_DEFAULTS.pilot.maxBindings, d: PLAN_DEFAULTS.pilot.maxDevices });
  assert.equal(pilot.expiresAt.getTime(), now.getTime() + PLAN_DEFAULTS.pilot.days * day);

  const prod = parseLicenseInput({ plan: 'production', maxBindings: 200, maxDevices: 12, expiresAt: '2027-12-31', note: ' PO 4411 ' }, null, now);
  assert.equal(prod.maxBindings, 200);
  assert.equal(prod.expiresAt.toISOString(), '2027-12-31T23:59:59.000Z', 'a plain date means the end of that day');
  assert.equal(prod.note, 'PO 4411');

  for (const bad of [
    null, [], 'pilot', {}, { plan: 'trial' }, { plan: 'pilot', seats: 5 }, { plan: 'pilot', status: 'active' }, { plan: 'pilot', tenant: 'other' },
    { plan: 'pilot', maxBindings: 0 }, { plan: 'pilot', maxBindings: -1 }, { plan: 'pilot', maxBindings: 1.5 }, { plan: 'pilot', maxBindings: '5' },
    { plan: 'pilot', maxBindings: MAX_BINDINGS_CEILING + 1 }, { plan: 'pilot', maxDevices: 0 }, { plan: 'pilot', maxDevices: 1e9 },
    { plan: 'pilot', expiresAt: 'soon' }, { plan: 'pilot', expiresAt: '2027-01-09' }, { plan: 'pilot', expiresAt: '2040-01-01' }, { plan: 'pilot', expiresAt: 1800000000 },
    { plan: 'pilot', note: 'x'.repeat(501) }, { plan: 'pilot', note: 5 },
  ]) {
    assert.throws(() => parseLicenseInput(bad, null, now), LicenseInputError, JSON.stringify(bad));
  }

  // A change keeps what the request leaves out.
  const current = { ...NO_LICENSE('acme'), state: 'active' as const, plan: 'pilot' as const, maxBindings: 9, maxDevices: 7, expiresAt: new Date('2027-03-01T00:00:00Z'), note: 'first' };
  const more = parseLicenseInput({ maxBindings: 12 }, current, now);
  assert.deepEqual({ p: more.plan, b: more.maxBindings, d: more.maxDevices, e: more.expiresAt.toISOString(), n: more.note },
    { p: 'pilot', b: 12, d: 7, e: '2027-03-01T00:00:00.000Z', n: 'first' });
  // Moving to another plan starts from that plan's values, not the old limits.
  const up = parseLicenseInput({ plan: 'production' }, current, now);
  assert.deepEqual({ b: up.maxBindings, d: up.maxDevices }, { b: PLAN_DEFAULTS.production.maxBindings, d: PLAN_DEFAULTS.production.maxDevices });
  assert.equal(up.expiresAt.getTime(), now.getTime() + PLAN_DEFAULTS.production.days * day);
  // Renewing a license that has ended gives a new end date, not the old one.
  const ended = { ...current, state: 'expired' as const, expiresAt: new Date('2027-01-01T00:00:00Z') };
  assert.equal(parseLicenseInput({}, ended, now).expiresAt.getTime(), now.getTime() + PLAN_DEFAULTS.pilot.days * day);
});


// The same cases are checked on the Go side (agent/clm/window_test.go, TestWindowOpen).
test('maintenance windows: open, closed, past midnight, and when the next one opens', () => {
  const night = [{ days: ['TUE', 'THU'], startUtc: '02:00', endUtc: '04:00' }];
  const late = [{ days: ['SAT'], startUtc: '23:00', endUtc: '01:30' }];
  const H = 3600 * 1000, M = 60 * 1000;
  const cases: [string, Window[], string, boolean, number][] = [
    ['no windows means any time', [], '2027-01-06T12:00:00Z', true, 0],
    ['first minute', night, '2027-01-05T02:00:00Z', true, 0],
    ['last minute', night, '2027-01-05T03:59:59Z', true, 0],
    ['the end is not included', night, '2027-01-05T04:00:00Z', false, 46 * H],
    ['just before', night, '2027-01-05T01:59:30Z', false, 30 * 1000],
    ['wrong day', night, '2027-01-06T02:30:00Z', false, 23 * H + 30 * M],
    ['after the last window of the week', night, '2027-01-07T04:00:00Z', false, 118 * H],
    ['past midnight, before', late, '2027-01-09T22:59:00Z', false, M],
    ['past midnight, evening part', late, '2027-01-09T23:10:00Z', true, 0],
    ['past midnight, morning part belongs to the day it started', late, '2027-01-10T01:29:00Z', true, 0],
    ['past midnight, over', late, '2027-01-10T01:30:00Z', false, 6 * 24 * H + 21 * H + 30 * M],
    ['the nearest of several', [...night, ...late], '2027-01-08T00:00:00Z', false, 47 * H],
  ];
  for (const [name, windows, at, open, wait] of cases) {
    const t = new Date(at);
    assert.equal(windowOpen(windows, t), open, name);
    assert.equal(nextWindowOpen(windows, t).getTime() - t.getTime(), wait, name);
  }
});

test('schedule: a renewal is due by the grant\'s rule, and held back after trouble', () => {
  const d = (s: string) => new Date(s);
  // 90 days, a third left: due on day 60.
  assert.equal(renewalDueAt(d('2027-01-01T00:00:00Z'), d('2027-04-01T00:00:00Z'), 1 / 3).toISOString(), '2027-03-02T00:00:00.000Z');
  assert.equal(renewalDueAt(d('2027-01-01T00:00:00Z'), d('2027-01-07T00:00:00Z'), 0.5).toISOString(), '2027-01-04T00:00:00.000Z');

  const at = d('2027-03-10T12:00:00Z');
  const ago = (h: number) => new Date(at.getTime() - h * 3600 * 1000);
  assert.equal(holdUntil([]), null);
  assert.equal(holdUntil([{ state: 'CLOSED', closedAt: ago(1) }, { state: 'FAILED', closedAt: ago(2) }]), null, 'a success clears earlier failures');
  assert.equal(holdUntil([{ state: 'FAILED', closedAt: ago(1) }])!.until.getTime(), at.getTime());
  assert.equal(holdUntil([{ state: 'ROLLED_BACK', closedAt: ago(1) }, { state: 'FAILED', closedAt: ago(3) }, { state: 'CLOSED', closedAt: ago(9) }, { state: 'FAILED', closedAt: ago(20) }])!.until.getTime(),
    at.getTime() + 3600 * 1000, 'two failures in a row wait two hours');
  assert.equal(holdUntil(Array.from({ length: 12 }, () => ({ state: 'FAILED', closedAt: ago(1) })))!.until.getTime(), ago(1).getTime() + CANCEL_HOLD_MS, 'never more than a day');
  assert.equal(holdUntil([{ state: 'CANCELLED', closedAt: ago(1) }, { state: 'CLOSED', closedAt: ago(5) }])!.until.getTime(), ago(1).getTime() + CANCEL_HOLD_MS);

  const base: ScheduleFacts = {
    licensed: true, paused: false, managedBy: 'clm', deviceActive: true, grantProblem: null, fraction: 1 / 3, maxOrdersPerSevenDays: 3, runnerActive: true,
    installed: { notBefore: d('2027-01-01T00:00:00Z'), notAfter: d('2027-04-01T00:00:00Z') }, activeJobId: null, recentJobs: 0, ended: [],
  };
  const status = (over: Partial<ScheduleFacts>, t = at) => decideSchedule({ ...base, ...over }, t).status;
  assert.equal(status({}), 'due');
  assert.equal(status({}, d('2027-03-01T23:59:59Z')), 'scheduled');
  assert.equal(status({}, d('2027-03-02T00:00:00Z')), 'due');
  assert.equal(status({}, d('2027-05-01T00:00:00Z')), 'due', 'an expired certificate is still due');
  assert.equal(decideSchedule(base, at).dueAt!.toISOString(), '2027-03-02T00:00:00.000Z');
  for (const off of [{ licensed: false }, { paused: true }, { managedBy: 'tlm' }, { deviceActive: false }, { grantProblem: 'the grant was revoked' },
    { runnerActive: false }, { installed: null }] as Partial<ScheduleFacts>[]) {
    assert.equal(status(off), 'off', JSON.stringify(off));
  }
  assert.equal(status({ activeJobId: 'job_1' }), 'in_progress');
  assert.equal(status({ recentJobs: 3 }), 'held');
  assert.equal(status({ ended: [{ state: 'FAILED', closedAt: ago(0.5) }] }), 'held');
  assert.equal(status({ ended: [{ state: 'FAILED', closedAt: ago(1.5) }] }), 'due');
  assert.equal(status({ ended: [{ state: 'CANCELLED', closedAt: ago(23) }] }), 'held');
  assert.equal(decideSchedule({ ...base, ended: [{ state: 'CANCELLED', closedAt: ago(23) }] }, at).heldUntil!.getTime(), at.getTime() + 3600 * 1000);
  // Nothing about the dates is guessed when the grant cannot be used.
  assert.equal(decideSchedule({ ...base, grantProblem: 'the grant has expired' }, at).dueAt, null);
});

test('schedule: the certificate authority\'s renewal window is used when the grant asks for it', () => {
  const d = (s: string) => new Date(s);
  // 90 days from 1 January. A third left means due on 2 March; a tenth left is 23 March.
  const installed = { notBefore: d('2027-01-01T00:00:00Z'), notAfter: d('2027-04-01T00:00:00Z') };
  const base: ScheduleFacts = {
    licensed: true, paused: false, managedBy: 'clm', deviceActive: true, grantProblem: null, fraction: 1 / 3, maxOrdersPerSevenDays: 3, runnerActive: true,
    installed, activeJobId: null, recentJobs: 0, ended: [],
  };
  const ari = (start: string, end: string, checked: string, seed = 'bnd_web04_portal_a1b2c3') => ({ windowStart: d(start), windowEnd: d(end), checkedAt: d(checked), seed });

  // The chosen moment is inside the window, the same every time, and differs between bindings.
  const start = d('2027-02-20T00:00:00Z'), end = d('2027-02-22T00:00:00Z');
  const picks = new Set<number>();
  for (let i = 0; i < 200; i++) {
    const at = ariRenewAt(`bnd_${i}`, start, end);
    assert.ok(at.getTime() >= start.getTime() && at.getTime() < end.getTime(), at.toISOString());
    assert.equal(ariRenewAt(`bnd_${i}`, start, end).getTime(), at.getTime());
    picks.add(at.getTime());
  }
  assert.ok(picks.size > 190, 'bindings are spread over the window');
  const early = [...picks].filter(t => t < start.getTime() + 24 * 3600 * 1000).length;
  assert.ok(early > 70 && early < 130, `about half fall in the first day, got ${early}`);

  // An earlier window than the share of lifetime: the authority's window decides.
  const now = d('2027-02-19T12:00:00Z');
  let s = decideSchedule({ ...base, ari: ari('2027-02-20T00:00:00Z', '2027-02-22T00:00:00Z', '2027-02-19T06:00:00Z') }, now);
  assert.equal(s.status, 'scheduled');
  assert.equal(s.timedBy, 'ari');
  assert.ok(s.dueAt!.getTime() >= start.getTime() && s.dueAt!.getTime() < end.getTime());
  assert.match(s.reason, /certificate authority suggests renewing between 2027-02-20 and 2027-02-22/);
  s = decideSchedule({ ...base, ari: ari('2027-02-20T00:00:00Z', '2027-02-22T00:00:00Z', '2027-02-21T23:00:00Z') }, d('2027-02-22T00:00:00Z'));
  assert.equal(s.status, 'due');
  assert.match(s.reason, /certificate authority suggested/);

  // A window that is already over (the authority wants the certificate replaced now) is due at once.
  s = decideSchedule({ ...base, ari: ari('2027-01-10T00:00:00Z', '2027-01-11T00:00:00Z', '2027-01-12T00:00:00Z') }, d('2027-01-12T01:00:00Z'));
  assert.equal(s.status, 'due');
  assert.equal(s.timedBy, 'ari');
  // The weekly limit and the hold after a failure still apply.
  assert.equal(decideSchedule({ ...base, recentJobs: 3, ari: ari('2027-01-10T00:00:00Z', '2027-01-11T00:00:00Z', '2027-01-12T00:00:00Z') }, d('2027-01-12T01:00:00Z')).status, 'held');

  // A later window than the share of lifetime is followed, so 2 March passes without a renewal.
  s = decideSchedule({ ...base, ari: ari('2027-03-10T00:00:00Z', '2027-03-12T00:00:00Z', '2027-03-04T00:00:00Z') }, d('2027-03-05T00:00:00Z'));
  assert.equal(s.status, 'scheduled');
  assert.equal(s.timedBy, 'ari');
  // But never later than a tenth of the lifetime left (23 March).
  s = decideSchedule({ ...base, ari: ari('2027-03-30T00:00:00Z', '2027-04-05T00:00:00Z', '2027-03-22T00:00:00Z') }, d('2027-03-22T12:00:00Z'));
  assert.equal(s.dueAt!.toISOString(), '2027-03-23T00:00:00.000Z');
  assert.equal(decideSchedule({ ...base, ari: ari('2027-03-30T00:00:00Z', '2027-04-05T00:00:00Z', '2027-03-23T00:00:00Z') }, d('2027-03-23T00:00:01Z')).status, 'due');

  // An answer the runner has not refreshed for three days is dropped, and the share of lifetime decides again.
  const stale = ari('2027-03-10T00:00:00Z', '2027-03-12T00:00:00Z', '2027-03-01T00:00:00Z');
  assert.equal(renewalTiming(installed, 1 / 3, stale, new Date(stale.checkedAt.getTime() + ARI_FRESH_MS)).timedBy, 'ari');
  s = decideSchedule({ ...base, ari: stale }, new Date(stale.checkedAt.getTime() + ARI_FRESH_MS + 1000));
  assert.equal(s.timedBy, 'lifetime');
  assert.equal(s.status, 'due');
  assert.equal(s.dueAt!.toISOString(), '2027-03-02T00:00:00.000Z');

  // No answer, or a window that is not one: the share of lifetime.
  assert.equal(decideSchedule({ ...base, ari: null }, now).timedBy, 'lifetime');
  assert.equal(decideSchedule({ ...base, ari: ari('2027-02-22T00:00:00Z', '2027-02-20T00:00:00Z', '2027-02-19T06:00:00Z') }, now).timedBy, 'lifetime');
  assert.equal(decideSchedule({ ...base, installed: null, ari: ari('2027-02-20T00:00:00Z', '2027-02-22T00:00:00Z', '2027-02-19T06:00:00Z') }, now).timedBy, null);
});

const testCert = (days: number): string =>
  execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', String(days), '-subj', '/CN=portal.example.com',
    '-keyout', '/dev/null'], { stdio: ['ignore', 'pipe', 'ignore'] }).toString();

test('an installed certificate is read for its dates only', () => {
  const pem = testCert(90);
  const c = readInstalledCert(pem + pem);
  assert.match(c.fingerprintSha256, /^[0-9a-f]{64}$/);
  assert.ok(Math.abs(c.notAfter.getTime() - c.notBefore.getTime() - 90 * 86400 * 1000) < 1000);
  for (const bad of [undefined, 7, '', 'hello', '-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n', pem.repeat(200)]) {
    assert.ok(outcome_(() => readInstalledCert(bad)), 'a certificate was accepted that is not one');
  }
});

const skip = process.env.CLM_TEST_DB ? false : 'set CLM_TEST_DB=1 and a throwaway database';
if (!skip) after(async () => { await (await import('../src/config/db')).default.end(); });

test('events: writers on one tenant form a single unbroken chain', { skip }, async () => {
  const { default: pool, initDb } = await import('../src/config/db');
  const { appendClmEvent, exportClmEvents } = await import('../src/lib/clmEvents');
  await initDb();
  const T = 'clmtest', OTHER = 'clmtest2';
  await pool.query(`DELETE FROM clm_job_events WHERE tenant_name IN ($1, $2)`, [T, OTHER]);

  const write = async (tenant: string, i: number, fail = false) => {
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      await appendClmEvent(client, tenant, { eventType: 'TEST_EVENT', actor: 'user:tëst@example.com', jobId: i % 2 ? `job_${i}` : null, details: { i } });
      if (fail) throw new Error('the change this event records failed');
      await client.query('COMMIT');
    } catch (e) { await client.query('ROLLBACK'); if (!fail) throw e; } finally { client.release(); }
  };
  // Twenty at once on one tenant, a few on another, and two whose transaction fails.
  await Promise.all([
    ...Array.from({ length: 20 }, (_, i) => write(T, i)),
    ...Array.from({ length: 3 }, (_, i) => write(OTHER, i)),
    write(T, 100, true), write(T, 101, true),
  ]);

  const x = await exportClmEvents(T);
  assert.equal(x.count, 20, 'a rolled-back change must leave no event');
  assert.deepEqual(x.events.map(e => e.seq), Array.from({ length: 20 }, (_, i) => i + 1));
  verifyChain(x);
  const other = await exportClmEvents(OTHER);
  assert.equal(other.count, 3);
  verifyChain(other);
  assert.equal(other.events[0].prev_hash, GENESIS_HASH, 'each tenant has its own chain');

  // A row edited in the database is caught by the export check.
  await pool.query(`UPDATE clm_job_events SET actor = 'user:someone-else@example.com' WHERE tenant_name = $1 AND seq = 7`, [T]);
  const edited = await exportClmEvents(T);
  assert.match(outcome(() => verifyChain(edited)) || '', /event 7 was changed/);
  await pool.query(`DELETE FROM clm_job_events WHERE tenant_name IN ($1, $2)`, [T, OTHER]);
});

test('jobs: one device gets a lease, and only it can report', { skip }, async () => {
  const { default: pool, initDb } = await import('../src/config/db');
  const { leaseNextJob, reportJobResult, JobRefused } = await import('../src/lib/clmJobStore');
  const { exportClmEvents } = await import('../src/lib/clmEvents');
  await initDb();
  const T = 'clmjobtest';
  const wipe = async () => {
    for (const t of ['clm_jobs', 'clm_grants', 'clm_bindings', 'clm_devices', 'clm_approver_keys', 'clm_job_events']) await pool.query(`DELETE FROM ${t} WHERE tenant_name = $1`, [T]);
  };
  await wipe();
  const H = { id: 'dev_jt_h', tenant: T, role: 'helper' as const, keySha256: 'a'.repeat(64) };
  const H2 = { id: 'dev_jt_h2', tenant: T, role: 'helper' as const, keySha256: 'b'.repeat(64) };
  const R = { id: 'dev_jt_r', tenant: T, role: 'runner' as const, keySha256: 'c'.repeat(64) };
  const R2 = { id: 'dev_jt_r2', tenant: T, role: 'runner' as const, keySha256: 'd'.repeat(64) };
  await pool.query(`INSERT INTO clm_approver_keys (tenant_name, key_id, public_key, label, status, statement, registered_by) VALUES ($1, 'k1', 'x', 'Approver', 'active', 'x', 'test')`, [T]);
  for (const d of [H, H2, R, R2]) {
    await pool.query(`INSERT INTO clm_devices (id, tenant_name, role, host, public_key, key_sha256, key_protection, enrollment, approver_key_id) VALUES ($1, $2, $3, 'h', 'x', $4, 'software', 'x', 'k1')`,
      [d.id, T, d.role, d.keySha256]);
  }
  const jobIds: string[] = [];
  for (let i = 0; i < 3; i++) {
    const b = `bnd_jt_${i}`;
    await pool.query(`INSERT INTO clm_bindings (id, tenant_name, device_id, label, created_by) VALUES ($1, $2, $3, 'x', 'test')`, [b, T, H.id]);
    await pool.query(`INSERT INTO clm_grants (binding_id, version, grant_id, tenant_name, body, body_sha256, signature, approver_key_id, runner_keys, expires_at, created_by)
                      VALUES ($1, 1, 'grt_01', $2, 'x', 'x', 'x', 'k1', $3, now() + interval '30 days', 'test')`, [b, T, [R.keySha256]]);
    jobIds.push(`job_${String(i).repeat(20)}`);
    await pool.query(`INSERT INTO clm_jobs (id, tenant_name, binding_id, grant_id, grant_version, trigger, created_by, created_at) VALUES ($1, $2, $3, 'grt_01', 1, 'manual', 'test', now() - ($4 || ' minutes')::interval)`,
      [jobIds[i], T, b, String(10 - i)]);
  }
  // A second job on a binding that has one in progress is impossible.
  await assert.rejects(pool.query(`INSERT INTO clm_jobs (id, tenant_name, binding_id, grant_id, grant_version, trigger, created_by) VALUES ('job_dup', $1, 'bnd_jt_0', 'grt_01', 1, 'manual', 'test')`, [T]), /idx_clm_jobs_one_active/);

  // Nothing for a runner yet, nothing for a helper the bindings do not live on.
  assert.equal(await leaseNextJob(R), null);
  assert.equal(await leaseNextJob(H2), null);

  // Twelve requests at once from the helper, then more until nothing is left: three jobs,
  // each leased exactly once. A request that arrives while another holds the rows may get
  // nothing and finds the job on its next try.
  const got = (await Promise.all(Array.from({ length: 12 }, () => leaseNextJob(H)))).filter(Boolean).map(l => l!.job);
  assert.ok(got.length >= 1);
  for (let l = await leaseNextJob(H); l; l = await leaseNextJob(H)) got.push(l.job);
  assert.deepEqual(got.map(j => j.job_id).sort(), [...jobIds].sort());
  assert.ok(got.every(j => j.step === 'GENERATE_KEY_AND_CSR' && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(j.lease_expires_at)));
  parseJob(canonical(got[0]));   // the job is in the form a device reads

  const refused = async (p: Promise<unknown>, status: number, text: RegExp) => {
    await assert.rejects(p, (e: any) => e instanceof JobRefused && e.status === status && text.test(e.message));
  };
  const csr = '-----BEGIN CERTIFICATE REQUEST-----\nMIIB\n-----END CERTIFICATE REQUEST-----\n';
  const J = jobIds[0];
  await refused(reportJobResult(H2, J, { step: 'GENERATE_KEY_AND_CSR', outcome: 'done', csrPem: csr }), 409, /does not hold a lease/);
  await refused(reportJobResult(R, J, { step: 'ORDER', outcome: 'done', certificatePem: 'x' }), 409, /does not hold a lease/);
  await refused(reportJobResult({ ...H, tenant: 'othertenant' }, J, { step: 'GENERATE_KEY_AND_CSR', outcome: 'done', csrPem: csr }), 409, /does not hold a lease/);
  await refused(reportJobResult(H, J, { step: 'DEPLOY', outcome: 'done', fingerprintSha256: 'a'.repeat(64) }), 400, /waiting for GENERATE_KEY_AND_CSR/);
  await refused(reportJobResult(H, J, { step: 'GENERATE_KEY_AND_CSR', outcome: 'done' }), 400, /signing request/);
  await refused(reportJobResult(H, J, { step: 'GENERATE_KEY_AND_CSR', outcome: 'done', csrPem: csr }, new Date(Date.now() + 11 * 60000)), 409, /does not hold a lease/);
  assert.equal((await reportJobResult(H, J, { step: 'GENERATE_KEY_AND_CSR', outcome: 'done', csrPem: csr })).state, 'KEY_READY');
  await refused(reportJobResult(H, J, { step: 'GENERATE_KEY_AND_CSR', outcome: 'done', csrPem: csr }), 409, /does not hold a lease/);

  // The order step goes to the runner the grant names, and to no other runner or helper.
  assert.equal(await leaseNextJob(R2), null);
  assert.equal(await leaseNextJob(H), null);
  const order = await leaseNextJob(R);
  assert.deepEqual([order!.job.job_id, order!.job.step, order!.data.csr_pem], [J, 'ORDER', csr]);
  assert.equal(await leaseNextJob(R), null, 'a leased job is not leased again');
  const p = await reportJobResult(R, J, { step: 'ORDER', outcome: 'progress' });
  assert.equal(p.state, 'ORDERED');
  assert.ok(p.leaseExpiresAt);
  await refused(reportJobResult(R, J, { step: 'ORDER', outcome: 'done', certificatePem: 'not a certificate' }), 400, /chain/);

  // A retry waits, then the same step is offered again.
  assert.equal((await reportJobResult(R, J, { step: 'ORDER', outcome: 'retry', retryAfterSeconds: 120, errorCode: 'rate_limited' })).state, 'RETRY_WAIT');
  assert.equal(await leaseNextJob(R), null, 'a waiting job is not offered early');
  const later = new Date(Date.now() + 3 * 60000);
  assert.equal((await leaseNextJob(R, later))!.job.step, 'ORDER');

  // A lease that runs out frees the job; after too many tries the job fails and frees the binding.
  let t = later;
  for (let i = 0; i < 4; i++) { t = new Date(t.getTime() + 11 * 60000); assert.equal((await leaseNextJob(R, t))!.job.job_id, J); }
  t = new Date(t.getTime() + 11 * 60000);
  assert.equal(await leaseNextJob(R, t), null);
  const failed = await pool.query(`SELECT state, active, error_code FROM clm_jobs WHERE id = $1`, [J]);
  assert.deepEqual(failed.rows[0], { state: 'FAILED', active: false, error_code: 'too_many_attempts' });

  // A paused binding offers nothing; a replaced grant fails the job instead of running it.
  const J1 = jobIds[1], J2 = jobIds[2];
  for (const j of [J1, J2]) await reportJobResult(H, j, { step: 'GENERATE_KEY_AND_CSR', outcome: 'done', csrPem: csr });
  await pool.query(`UPDATE clm_bindings SET paused = true WHERE id = 'bnd_jt_1'`);
  await pool.query(`INSERT INTO clm_grants (binding_id, version, grant_id, tenant_name, body, body_sha256, signature, approver_key_id, runner_keys, expires_at, created_by)
                    VALUES ('bnd_jt_2', 2, 'grt_01', $1, 'x', 'y', 'x', 'k1', $2, now() + interval '30 days', 'test')`, [T, [R.keySha256]]);
  assert.equal(await leaseNextJob(R), null);
  const after2 = await pool.query(`SELECT id, state, active, error_code FROM clm_jobs WHERE id = ANY($1) ORDER BY id`, [[J1, J2]]);
  assert.deepEqual(after2.rows, [{ id: J1, state: 'KEY_READY', active: true, error_code: null }, { id: J2, state: 'FAILED', active: false, error_code: 'grant_not_usable' }]);
  // A revoked approver key stops jobs under the grants it signed.
  await pool.query(`UPDATE clm_bindings SET paused = false WHERE id = 'bnd_jt_1'`);
  await pool.query(`UPDATE clm_approver_keys SET status = 'revoked' WHERE tenant_name = $1`, [T]);
  assert.equal(await leaseNextJob(R), null);
  assert.equal((await pool.query(`SELECT state FROM clm_jobs WHERE id = $1`, [J1])).rows[0].state, 'FAILED');

  // Every lease, result and failure is in the tenant's chain.
  const x = await exportClmEvents(T);
  verifyChain(x);
  const types = x.events.map(e => e.event_type);
  for (const want of ['JOB_LEASED', 'KEY_GENERATED', 'CERT_ORDERED', 'JOB_RETRY', 'JOB_FAILED']) assert.ok(types.includes(want), `no ${want} event`);
  await wipe();
});

test('scheduler: starts a renewal when one is due, and the install step waits for a window', { skip }, async () => {
  const { default: pool, initDb } = await import('../src/config/db');
  const { leaseNextJob, reportJobResult } = await import('../src/lib/clmJobStore');
  const { runClmScheduler, bindingSchedules } = await import('../src/lib/clmScheduler');
  const { exportClmEvents } = await import('../src/lib/clmEvents');
  await initDb();
  const T = 'clmschedtest';
  const wipe = async () => {
    for (const t of ['clm_jobs', 'clm_grants', 'clm_bindings', 'clm_devices', 'clm_approver_keys', 'clm_job_events', 'clm_licenses']) await pool.query(`DELETE FROM ${t} WHERE tenant_name = $1`, [T]);
  };
  await wipe();
  // The good grant of the shared cases: renew with 0.33 of the lifetime left, three renewals a week, windows on SAT and SUN 01:00 to 05:00 UTC.
  const signed = V.cases.find(c => c.name === 'good grant')!.signed;
  const body = Buffer.from(signed.body, 'base64').toString('latin1');
  const H = { id: 'dev_st_h', tenant: T, role: 'helper' as const, keySha256: 'e'.repeat(64) };
  // The runner is the one the signed grant names: the start check reads the grant itself, not the row beside it.
  const R = { id: 'dev_st_r', tenant: T, role: 'runner' as const, keySha256: V.runner_key_sha256 };
  await pool.query(`INSERT INTO clm_approver_keys (tenant_name, key_id, public_key, label, status, statement, registered_by) VALUES ($1, 'k1', 'x', 'Approver', 'active', 'x', 'test')`, [T]);
  for (const d of [H, R]) {
    await pool.query(`INSERT INTO clm_devices (id, tenant_name, role, host, public_key, key_sha256, key_protection, enrollment, approver_key_id) VALUES ($1, $2, $3, 'h', 'x', $4, 'software', 'x', 'k1')`,
      [d.id, T, d.role, d.keySha256]);
  }
  const B = ['bnd_st_due', 'bnd_st_early', 'bnd_st_none', 'bnd_st_paused'];
  for (const b of B) {
    await pool.query(`INSERT INTO clm_bindings (id, tenant_name, device_id, label, created_by, paused) VALUES ($1, $2, $3, 'x', 'test', $4)`, [b, T, H.id, b === 'bnd_st_paused']);
    await pool.query(`INSERT INTO clm_grants (binding_id, version, grant_id, tenant_name, body, body_sha256, signature, approver_key_id, runner_keys, expires_at, created_by)
                      VALUES ($1, 3, 'grt_01', $2, $3, 'x', 'x', 'k1', $4, '2027-12-16T00:00:00Z', 'test')`, [b, T, body, [R.keySha256]]);
  }
  const installed = (b: string, from: string, to: string) => pool.query(
    `UPDATE clm_bindings SET installed_fingerprint = $2, installed_not_before = $3, installed_not_after = $4, installed_reported_at = $3 WHERE id = $1`, [b, 'a'.repeat(64), from, to]);
  // 90-day certificates: due a little after day 60.
  await installed('bnd_st_due', '2027-01-01T00:00:00Z', '2027-04-01T00:00:00Z');
  await installed('bnd_st_paused', '2027-01-01T00:00:00Z', '2027-04-01T00:00:00Z');
  await installed('bnd_st_early', '2027-02-01T00:00:00Z', '2027-05-02T00:00:00Z');
  const mine = (run: { started: { tenant: string; bindingId: string; jobId: string }[] }) => run.started.filter(s => s.tenant === T);

  // Wednesday 2027-03-03 12:00 UTC: one binding is due. Without a license nothing starts.
  const wed = new Date('2027-03-03T12:00:00Z');
  assert.deepEqual(mine(await runClmScheduler(wed)), []);
  assert.equal((await bindingSchedules(T, wed)).get('bnd_st_due')!.status, 'off');
  await pool.query(`INSERT INTO clm_licenses (tenant_name, plan, status, max_bindings, max_devices, expires_at, granted_by, updated_by) VALUES ($1, 'pilot', 'active', 10, 10, '2028-01-01T00:00:00Z', 'test', 'test')`, [T]);
  const view = await bindingSchedules(T, wed);
  assert.deepEqual(B.map(b => view.get(b)!.status), ['due', 'scheduled', 'off', 'off']);
  // 0.33 of 90 days is 29.7 days before the end.
  assert.equal(view.get('bnd_st_due')!.dueAt!.toISOString(), '2027-03-02T07:12:00.000Z');
  assert.match(view.get('bnd_st_none')!.reason, /has not reported an installed certificate/);
  assert.deepEqual([view.get('bnd_st_due')!.windowOpenNow, view.get('bnd_st_due')!.nextWindowOpensAt!.toISOString()], [false, '2027-03-06T01:00:00.000Z']);

  const first = mine(await runClmScheduler(wed));
  assert.deepEqual(first.map(s => s.bindingId), ['bnd_st_due']);
  const J = first[0].jobId;
  const job = async () => (await pool.query(`SELECT state, trigger, created_by, active, not_before FROM clm_jobs WHERE id = $1`, [J])).rows[0];
  assert.deepEqual([(await job()).trigger, (await job()).created_by], ['expiry', 'scheduler']);
  // A second pass starts nothing more: the binding has a renewal in progress.
  assert.deepEqual(mine(await runClmScheduler(new Date(wed.getTime() + 300000))), []);
  assert.equal((await bindingSchedules(T, wed)).get('bnd_st_due')!.status, 'in_progress');

  // The key and the order go ahead at once. The certificate then waits for Saturday 01:00.
  const csr = '-----BEGIN CERTIFICATE REQUEST-----\nMIIB\n-----END CERTIFICATE REQUEST-----\n';
  assert.equal((await leaseNextJob(H, wed))!.job.trigger, 'expiry');
  await reportJobResult(H, J, { step: 'GENERATE_KEY_AND_CSR', outcome: 'done', csrPem: csr }, wed);
  assert.equal((await leaseNextJob(R, wed))!.job.step, 'ORDER');
  const pem = testCert(90);
  const fp = readInstalledCert(pem).fingerprintSha256;
  // The certificate of this test is not for the grant's names, so it is put in place directly.
  await pool.query(`UPDATE clm_jobs SET state = 'ISSUED', attempts = 0, lease_device_id = NULL, lease_expires_at = NULL, certificate_pem = $2, cert_fingerprint = $3 WHERE id = $1`, [J, pem, fp]);
  assert.equal(await leaseNextJob(H, wed), null, 'the install step is not offered outside a window');
  assert.equal(new Date((await job()).not_before).toISOString(), '2027-03-06T01:00:00.000Z');
  assert.equal(await leaseNextJob(H, new Date('2027-03-06T00:59:00Z')), null);
  const sat = new Date('2027-03-06T01:00:30Z');
  const deploy = await leaseNextJob(H, sat);
  assert.deepEqual([deploy!.job.step, deploy!.data.certificate_pem], ['DEPLOY', pem]);
  // Once the switch has started it runs to the end, window or not.
  await reportJobResult(H, J, { step: 'DEPLOY', outcome: 'done', fingerprintSha256: fp }, sat);
  const mon = new Date('2027-03-08T09:00:00Z');
  assert.equal((await leaseNextJob(H, mon))!.job.step, 'VERIFY');
  await reportJobResult(H, J, { step: 'VERIFY', outcome: 'done', fingerprintSha256: fp }, mon);
  // The verified certificate becomes the installed one, and the next renewal is counted from it.
  const b = (await pool.query(`SELECT installed_fingerprint FROM clm_bindings WHERE id = 'bnd_st_due'`)).rows[0];
  assert.equal(b.installed_fingerprint, fp);
  assert.equal((await leaseNextJob(H, mon))!.job.step, 'CLEANUP');
  await reportJobResult(H, J, { step: 'CLEANUP', outcome: 'done' }, mon);
  assert.equal((await job()).state, 'CLOSED');

  // A failed automatic renewal is tried again after an hour, not at the next pass; a cancelled one after a day.
  await installed('bnd_st_due', '2027-01-01T00:00:00Z', '2027-04-01T00:00:00Z');
  const t0 = new Date('2027-03-08T10:00:00Z');
  const J2 = mine(await runClmScheduler(t0))[0].jobId;
  await leaseNextJob(H, t0);
  await reportJobResult(H, J2, { step: 'GENERATE_KEY_AND_CSR', outcome: 'failed', errorCode: 'key_storage' }, t0);
  assert.deepEqual(mine(await runClmScheduler(new Date(t0.getTime() + 59 * 60000))), []);
  const held = (await bindingSchedules(T, new Date(t0.getTime() + 59 * 60000))).get('bnd_st_due')!;
  assert.deepEqual([held.status, held.heldUntil!.toISOString()], ['held', '2027-03-08T11:00:00.000Z']);
  const t1 = new Date(t0.getTime() + 61 * 60000);
  const J3 = mine(await runClmScheduler(t1))[0].jobId;
  await pool.query(`UPDATE clm_jobs SET state = 'CANCELLED', active = false, closed_at = $2 WHERE id = $1`, [J3, t1]);
  assert.deepEqual(mine(await runClmScheduler(new Date(t1.getTime() + 23 * 3600000))), []);
  // The grant allows three renewals in seven days; the first and the failed one count, the cancelled one does not.
  const t2 = new Date(t1.getTime() + 25 * 3600000);
  assert.equal(mine(await runClmScheduler(t2)).length, 1);
  await pool.query(`UPDATE clm_jobs SET state = 'FAILED', active = false, closed_at = $1 WHERE tenant_name = $2 AND active`, [t2, T]);
  const t3 = new Date(t2.getTime() + 5 * 3600000);
  assert.deepEqual(mine(await runClmScheduler(t3)), []);
  assert.match((await bindingSchedules(T, t3)).get('bnd_st_due')!.reason, /allows 3 renewals in 7 days/);

  // A suspended license stops automatic starts.
  await pool.query(`DELETE FROM clm_jobs WHERE tenant_name = $1`, [T]);
  await pool.query(`UPDATE clm_licenses SET status = 'suspended' WHERE tenant_name = $1`, [T]);
  assert.deepEqual(mine(await runClmScheduler(t3)), []);

  const types = (await exportClmEvents(T)).events;
  verifyChain(await exportClmEvents(T));
  assert.ok(types.some(e => e.event_type === 'JOB_SCHEDULED' && e.actor === 'system' && e.body.includes('"trigger":"expiry"')));
  await wipe();
});

test('emergency rotation: an order starts one job for each binding, past the window and the weekly limit', { skip }, async () => {
  const { default: pool, initDb } = await import('../src/config/db');
  const { leaseNextJob, reportJobResult, startJob } = await import('../src/lib/clmJobStore');
  const { storeEmergency, listEmergencyOrders, EmergencyRefused } = await import('../src/lib/clmEmergency');
  const { exportClmEvents } = await import('../src/lib/clmEvents');
  await initDb();
  const T = 'clmemgtest';
  const wipe = async () => {
    for (const t of ['clm_emergency_orders', 'clm_jobs', 'clm_grants', 'clm_bindings', 'clm_devices', 'clm_approver_keys', 'clm_job_events']) await pool.query(`DELETE FROM ${t} WHERE tenant_name = $1`, [T]);
  };
  await wipe();

  // A real approver key, so the server checks a real signature.
  const pair = crypto.generateKeyPairSync('ed25519');
  const rawPub = pair.publicKey.export({ format: 'der', type: 'spki' }).subarray(12);
  const kid = crypto.createHash('sha256').update(rawPub).digest('hex');
  const sign = (body: Record<string, unknown>, key = pair.privateKey, keyId = kid): Signed => {
    const text = Buffer.from(canonical(body), 'utf8');
    return { type: 'quarkshield.clm.signed', alg: 'Ed25519', key_id: keyId, body: text.toString('base64'),
      signature: crypto.sign(null, Buffer.concat([Buffer.from('QuarkShield CLM signed object v1\n'), text]), key).toString('base64') };
  };
  await pool.query(`INSERT INTO clm_approver_keys (tenant_name, key_id, public_key, label, status, statement, registered_by) VALUES ($1, $2, $3, 'Approver', 'active', 'x', 'test')`, [T, kid, rawPub.toString('base64')]);
  const H = { id: 'dev_em_h', tenant: T, role: 'helper' as const, keySha256: 'e'.repeat(64) };
  const R = { id: 'dev_em_r', tenant: T, role: 'runner' as const, keySha256: V.runner_key_sha256 };
  for (const d of [H, R]) {
    await pool.query(`INSERT INTO clm_devices (id, tenant_name, role, host, public_key, key_sha256, key_protection, enrollment, approver_key_id) VALUES ($1, $2, $3, 'h', 'x', $4, 'software', 'x', $5)`,
      [d.id, T, d.role, d.keySha256, kid]);
  }
  // The good grant of the shared cases: three renewals a week, windows on SAT and SUN 01:00 to 05:00 UTC, no backup CA.
  const good = Buffer.from(V.cases.find(c => c.name === 'good grant')!.signed.body, 'base64').toString('latin1');
  const withBackup = (() => { const g = JSON.parse(good); g.ca.backup_connector = 'backup-ca'; return canonical(g); })();
  const [A, B, C, D, P, K] = ['bnd_em_a', 'bnd_em_b', 'bnd_em_c', 'bnd_em_d', 'bnd_em_paused', 'bnd_em_backup'];
  for (const b of [A, B, C, D, P, K]) {
    await pool.query(`INSERT INTO clm_bindings (id, tenant_name, device_id, label, created_by, paused) VALUES ($1, $2, $3, 'x', 'test', $4)`, [b, T, H.id, b === P]);
    await pool.query(`INSERT INTO clm_grants (binding_id, version, grant_id, tenant_name, body, body_sha256, signature, approver_key_id, runner_keys, expires_at, created_by)
                      VALUES ($1, 3, 'grt_01', $2, $3, 'x', 'x', $4, $5, '2027-12-16T00:00:00Z', 'test')`, [b, T, b === K ? withBackup : good, kid, [R.keySha256]]);
  }
  const t0 = new Date(Math.floor(Date.now() / 1000) * 1000);
  const iso = (d: Date) => d.toISOString().replace(/\.\d{3}Z$/, 'Z');
  const orderBody = (id: string, bindings: string[], change: Record<string, unknown> = {}) => ({
    type: EMERGENCY_TYPE, order_id: id, tenant: T, reason: 'key_compromise', use_backup_ca: false,
    bindings: bindings.map(b => ({ binding_id: b, grant_id: 'grt_01', grant_version: 3 })),
    issued_at: iso(t0), expires_at: iso(new Date(t0.getTime() + 2 * 86400000)), ...change,
  });
  const by = { email: 'admin@example.com', actor: 'user:admin@example.com' };
  const refused = async (p: Promise<unknown>, status: number, text: RegExp) => {
    await assert.rejects(p, (e: any) => e instanceof EmergencyRefused && e.status === status && text.test(e.message), `expected ${status} ${text}`);
  };
  const count = async (table: string) => (await pool.query(`SELECT COUNT(*)::int AS n FROM ${table} WHERE tenant_name = $1`, [T])).rows[0].n;

  // Refusals at upload. None of them leaves an order or a job behind.
  const other = crypto.generateKeyPairSync('ed25519');
  await refused(storeEmergency(T, sign(orderBody('emg_no1', [A]), other.privateKey, 'f'.repeat(64)), by, t0), 400, /not signed by an active approver key/);
  await refused(storeEmergency(T, sign(orderBody('emg_no2', [A]), other.privateKey), by, t0), 400, /signed by a different key|signature/);
  await refused(storeEmergency(T, sign(orderBody('emg_no3', [A], { tenant: 'someoneelse' })), by, t0), 400, /for tenant "someoneelse"/);
  await refused(storeEmergency(T, sign(orderBody('emg_no4', [A], { issued_at: iso(new Date(t0.getTime() - 3 * 86400000)), expires_at: iso(new Date(t0.getTime() - 86400000)) })), by, t0), 400, /has expired/);
  await refused(storeEmergency(T, sign(orderBody('emg_no5', [A], { all_bindings: true })), by, t0), 400, /unknown field/);
  await refused(storeEmergency(T, { ...sign(orderBody('emg_no6', [A])), signature: sign(orderBody('emg_no6', [B])).signature }, by, t0), 400, /signature|signed/);
  await refused(storeEmergency(T, sign(orderBody('emg_no7', [A, 'bnd_of_another_tenant'])), by, t0), 400, /nothing was started.*bnd_of_another_tenant: This tenant has no binding/);
  await refused(storeEmergency(T, sign({ ...orderBody('emg_no8', [A]), bindings: [{ binding_id: A, grant_id: 'grt_01', grant_version: 2 }] }), by, t0), 409, /signed against grant grt_01 version 2, but grt_01 version 3 is the newest/);
  await refused(storeEmergency(T, sign(orderBody('emg_no9', [A], { use_backup_ca: true })), by, t0), 409, /backup certificate authority.*names none/);
  await refused(storeEmergency(T, sign(orderBody('emg_no10', [A, P])), by, t0), 409, /bnd_em_paused: This binding is paused/);
  assert.deepEqual([await count('clm_emergency_orders'), await count('clm_jobs')], [0, 0]);
  assert.ok(!(await exportClmEvents(T)).events.some(e => e.event_type === 'EMERGENCY_ORDERED'), 'a refused order left an event');

  // A helper that is switching certificates right now is not interrupted, and the order starts nothing.
  const mid = await startJob(pool as any, T, D, { trigger: 'manual', createdBy: 'x', actor: 'user:x' }, t0);
  assert.ok('job' in mid);
  await pool.query(`UPDATE clm_jobs SET state = 'DEPLOYED' WHERE id = $1`, [(mid as any).job.id]);
  try {
    await storeEmergency(T, sign(orderBody('emg_no11', [A, D])), by, t0);
    assert.fail('an order was taken while a helper was switching certificates');
  } catch (e: any) {
    assert.ok(e instanceof EmergencyRefused && e.status === 409 && /switching certificates/.test(e.message));
    assert.deepEqual(e.problems, [{ bindingId: D, reason: e.problems[0].reason }]);
  }
  // A job that stopped for a person is not written over either.
  await pool.query(`UPDATE clm_jobs SET state = 'NEEDS_ATTENTION' WHERE binding_id = $1`, [D]);
  await refused(storeEmergency(T, sign(orderBody('emg_no12', [D])), by, t0), 409, /needs a person to look at the host/);
  assert.deepEqual([await count('clm_emergency_orders'), await count('clm_jobs')], [0, 1]);

  // A is in the middle of an ordinary renewal. B has used up the three renewals a week its grant allows.
  const ordinary = await startJob(pool as any, T, A, { trigger: 'manual', createdBy: 'x', actor: 'user:x' }, t0) as { job: any };
  await leaseNextJob(H, t0);
  await reportJobResult(H, ordinary.job.id, { step: 'GENERATE_KEY_AND_CSR', outcome: 'done', csrPem: '-----BEGIN CERTIFICATE REQUEST-----\nMIIB\n-----END CERTIFICATE REQUEST-----\n' }, t0);
  for (let i = 0; i < 3; i++) {
    await pool.query(`INSERT INTO clm_jobs (id, tenant_name, binding_id, grant_id, grant_version, trigger, state, active, created_by, created_at, closed_at)
                      VALUES ($1, $2, $3, 'grt_01', 3, 'manual', 'CLOSED', false, 'x', $4, $4)`, [`job_${String(i).repeat(20)}`, T, B, new Date(t0.getTime() - (i + 1) * 3600000)]);
  }
  const limit = await startJob(pool as any, T, B, { trigger: 'manual', createdBy: 'x', actor: 'user:x' }, t0);
  assert.ok('refusal' in limit && limit.refusal[0] === 429, 'the weekly limit of the grant does not hold for an ordinary renewal');
  // C has an ordinary renewal that started long before the order.
  const older = await startJob(pool as any, T, C, { trigger: 'manual', createdBy: 'x', actor: 'user:x' }, new Date(t0.getTime() - 3600000)) as { job: any };

  const signed = sign(orderBody('emg_ok1', [B, A]));
  const out = await storeEmergency(T, signed, by, t0);
  assert.equal(out.alreadyOnRecord, false);
  assert.deepEqual([out.order.id, out.order.reason, out.order.useBackupCa, out.order.bindingCount, out.order.createdBy], ['emg_ok1', 'key_compromise', false, 2, 'admin@example.com']);
  assert.deepEqual(out.order.jobs.map(j => [j.bindingId, j.state, j.inProgress]), [[A, 'SCHEDULED', true], [B, 'SCHEDULED', true]]);
  const [JA, JB] = out.order.jobs.map(j => j.id);
  const row = async (id: string) => (await pool.query(`SELECT * FROM clm_jobs WHERE id = $1`, [id])).rows[0];
  // The ordinary renewal on A gave way.
  const gone = await row(ordinary.job.id);
  assert.deepEqual([gone.state, gone.active, gone.error_code], ['CANCELLED', false, 'superseded_by_emergency']);
  assert.deepEqual([(await row(JA)).trigger, (await row(JA)).emergency_order_id, (await row(JA)).created_by], ['emergency', 'emg_ok1', 'admin@example.com']);

  // The same file again changes nothing. Another order under the same ID is refused.
  const again = await storeEmergency(T, signed, by, new Date(t0.getTime() + 60000));
  assert.deepEqual([again.alreadyOnRecord, again.order.jobs.length], [true, 2]);
  await refused(storeEmergency(T, sign(orderBody('emg_ok1', [C])), by, t0), 409, /different order already uses this order ID/);
  // A second order for a binding that is being rotated is refused, and C is left alone.
  await refused(storeEmergency(T, sign(orderBody('emg_no13', [A, C])), by, t0), 409, /already has an emergency rotation in progress/);
  assert.equal((await row(older.job.id)).state, 'SCHEDULED');
  assert.equal(await count('clm_emergency_orders'), 1);

  // Emergency jobs are handed out before the older ordinary one, each with the signed order.
  const first = await leaseNextJob(H, t0);
  const second = await leaseNextJob(H, t0);
  assert.deepEqual([first!.job.job_id, second!.job.job_id].sort(), [JA, JB].sort());
  assert.deepEqual([first!.job.trigger, first!.job.step], ['emergency', 'GENERATE_KEY_AND_CSR']);
  assert.deepEqual([first!.data.emergency_order, second!.data.emergency_order], [signed, signed], 'the device does not get the exact signed order');
  const third = await leaseNextJob(H, t0);
  assert.deepEqual([third!.job.job_id, third!.data.emergency_order], [older.job.id, undefined], 'an ordinary job came with an emergency order');
  const csr = '-----BEGIN CERTIFICATE REQUEST-----\nMIIB\n-----END CERTIFICATE REQUEST-----\n';
  await reportJobResult(H, JA, { step: 'GENERATE_KEY_AND_CSR', outcome: 'done', csrPem: csr }, t0);
  const toRunner = await leaseNextJob(R, t0);
  assert.deepEqual([toRunner!.job.job_id, toRunner!.job.step, toRunner!.data.csr_pem, toRunner!.data.emergency_order], [JA, 'ORDER', csr, signed]);

  // The install step does not wait for the grant's weekend window. The ordinary one does.
  const pem = testCert(90);
  const fp = readInstalledCert(pem).fingerprintSha256;
  const issue = (id: string) => pool.query(`UPDATE clm_jobs SET state = 'ISSUED', attempts = 0, lease_device_id = NULL, lease_expires_at = NULL, certificate_pem = $2, cert_fingerprint = $3 WHERE id = $1`, [id, pem, fp]);
  await issue(JA);
  await issue(older.job.id);
  await pool.query(`UPDATE clm_jobs SET lease_device_id = NULL, lease_expires_at = NULL WHERE id = $1`, [JB]);
  const wed = new Date('2027-01-06T12:00:00Z');
  // Both emergency jobs are offered, in either order: one to install, one to start.
  const offered = [await leaseNextJob(H, wed), await leaseNextJob(H, wed)];
  assert.deepEqual(offered.map(l => `${l!.job.job_id}:${l!.job.step}`).sort(), [`${JA}:DEPLOY`, `${JB}:GENERATE_KEY_AND_CSR`].sort());
  const deploy = offered.find(l => l!.job.job_id === JA)!;
  assert.deepEqual([deploy.data.certificate_pem, deploy.data.emergency_order], [pem, signed]);
  await reportJobResult(H, JA, { step: 'DEPLOY', outcome: 'done', fingerprintSha256: fp }, wed);
  const verify = await leaseNextJob(H, wed);
  assert.deepEqual([verify!.job.job_id, verify!.job.step, verify!.data.emergency_order], [JA, 'VERIFY', signed]);
  assert.equal(await leaseNextJob(H, wed), null, 'an ordinary install was offered outside the window');
  assert.equal(new Date((await row(older.job.id)).not_before).toISOString(), '2027-01-09T01:00:00.000Z', 'the ordinary install was not set aside until the window');

  // The order's jobs do not count against the renewals that follow.
  await pool.query(`UPDATE clm_jobs SET state = 'CLOSED', active = false, closed_at = $2 WHERE emergency_order_id = 'emg_ok1' AND tenant_name = $1`, [T, wed]);
  await pool.query(`DELETE FROM clm_jobs WHERE tenant_name = $1 AND binding_id = $2 AND emergency_order_id IS NULL`, [T, B]);
  assert.ok('job' in await startJob(pool as any, T, B, { trigger: 'manual', createdBy: 'x', actor: 'user:x' }, wed), 'an emergency job used up the weekly limit');

  // The backup CA is taken only for a grant that names one.
  const backup = await storeEmergency(T, sign(orderBody('emg_ok2', [K], { use_backup_ca: true, reason: 'ca_incident' })), by, t0);
  assert.deepEqual([backup.order.useBackupCa, backup.order.reason, backup.order.jobs.length], [true, 'ca_incident', 1]);

  const list = await listEmergencyOrders(T);
  assert.deepEqual(list.map(o => [o.id, o.jobs.length]).sort(), [['emg_ok1', 2], ['emg_ok2', 1]]);
  assert.deepEqual(list.find(o => o.id === 'emg_ok1')!.jobs.map(j => j.state), ['CLOSED', 'CLOSED']);
  assert.deepEqual(await listEmergencyOrders('someoneelse'), []);

  const chain = await exportClmEvents(T);
  verifyChain(chain);
  const ev = (type: string) => chain.events.filter(e => e.event_type === type).map(e => JSON.parse(e.body));
  assert.deepEqual(ev('EMERGENCY_ORDERED').map(d => [d.order_id, d.reason, d.use_backup_ca, d.binding_ids, d.approver_key_id]),
    [['emg_ok1', 'key_compromise', false, [A, B], kid], ['emg_ok2', 'ca_incident', true, [K], kid]]);
  assert.equal(ev('JOB_SCHEDULED').filter(d => d.trigger === 'emergency' && d.emergency_order_id === 'emg_ok1' && d.reason === 'key_compromise').length, 2);
  assert.deepEqual(ev('JOB_CANCELLED').filter(d => d.emergency_order_id).map(d => [d.binding_id, d.from_state, d.emergency_order_id]), [[A, 'KEY_READY', 'emg_ok1']]);
  assert.ok(!JSON.stringify(chain).includes('BEGIN CERTIFICATE'), 'the audit log holds a certificate');
  await wipe();
});

test('activity: only short, named details of an event reach the console', () => {
  const body = JSON.stringify({
    binding_id: 'bnd_web_1a2b3c', label: 'Web shop', grant_version: 3, error_code: 'dns_timeout',
    csr_pem: '-----BEGIN CERTIFICATE REQUEST-----', certificate_pem: 'x', nested: { label: 'no' }, state: '',
    host: 'h'.repeat(400),
  });
  const d = activityDetails(body);
  assert.deepEqual(Object.keys(d).sort(), ['binding_id', 'error_code', 'grant_version', 'host', 'label']);
  assert.equal(d.grant_version, 3);
  assert.equal(String(d.host).length, 201);
  assert.deepEqual(activityDetails('not json'), {});
  assert.deepEqual(activityDetails('[1,2]'), {});
  assert.deepEqual(activityDetails('null'), {});
});

// ---- Revocation ------------------------------------------------------------------------

/** A certificate of a service, not a CA, as a revocation order is about. */
const leafCert = (): string =>
  execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '30', '-subj', '/CN=portal.example.com',
    '-addext', 'basicConstraints=critical,CA:FALSE', '-addext', 'subjectAltName=DNS:portal.example.com', '-keyout', '/dev/null'], { stdio: ['ignore', 'pipe', 'ignore'] }).toString();

const namesOf = (pem: string) => {
  const c = new crypto.X509Certificate(pem);
  return { fingerprintSha256: crypto.createHash('sha256').update(c.raw).digest('hex'), serial: normalSerial(c.serialNumber) };
};

test('revocation: the certificate must be the one the order names', () => {
  assert.equal(normalSerial('00AB0F'), 'ab0f');
  assert.equal(normalSerial('0'), '0');
  assert.equal(normalSerial('000'), '0');
  const pem = leafCert();
  const order = namesOf(pem);
  const c = readCertToRevoke(pem + testCert(5), order);
  assert.equal(c.fingerprintSha256, order.fingerprintSha256);
  assert.equal(c.pem.match(/BEGIN CERTIFICATE/g)!.length, 1, 'only the first certificate is kept');
  assert.match(outcome_(() => readCertToRevoke(pem, { ...order, fingerprintSha256: 'a'.repeat(64) }))!, /not the one the revocation order names/);
  assert.match(outcome_(() => readCertToRevoke(pem, { ...order, serial: '1' }))!, /serial number/);
  const ca = execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '5', '-subj', '/CN=Example CA',
    '-addext', 'basicConstraints=critical,CA:TRUE', '-keyout', '/dev/null'], { stdio: ['ignore', 'pipe', 'ignore'] }).toString();
  assert.match(outcome_(() => readCertToRevoke(ca, namesOf(ca)))!, /CA certificate/);
  for (const bad of [undefined, 7, '', 'hello', '-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n']) {
    assert.ok(outcome_(() => readCertToRevoke(bad, order)), 'something that is not a certificate was accepted');
  }
});

test('revocation: a runner report is read strictly and moves the order one way', () => {
  const fp = 'c'.repeat(64);
  assert.deepEqual(parseRevocationResult({ outcome: 'done', fingerprint_sha256: fp, already_revoked: true }), { outcome: 'done', fingerprintSha256: fp, alreadyRevoked: true });
  assert.equal(parseRevocationResult({ outcome: 'retry', error_code: 'ca_rate_limited', message: 'slow\u0007down', retry_after_seconds: 60 }).message, 'slow down');
  for (const bad of [null, [], 'done', { outcome: 'progress' }, { outcome: 'done' }, { outcome: 'done', fingerprint_sha256: 'AB' }, { outcome: 'failed', error_code: 'Bad Code' },
    { outcome: 'retry', retry_after_seconds: 0 }, { outcome: 'failed', state: 'REQUESTED' }, { outcome: 'done', fingerprint_sha256: fp, already_revoked: 'yes' }]) {
    assert.ok(outcome_(() => parseRevocationResult(bad)), `accepted: ${JSON.stringify(bad)}`);
  }
  assert.deepEqual(revocationTransition({ outcome: 'done', fingerprintSha256: fp }, 1), { state: 'REQUESTED', event: 'REVOCATION_REQUESTED', retry: false });
  assert.deepEqual(revocationTransition({ outcome: 'retry' }, 1), { state: 'QUEUED', event: 'REVOCATION_RETRY', retry: true });
  assert.equal(revocationTransition({ outcome: 'retry' }, 6).state, 'FAILED', 'an order is not retried for ever');
  assert.deepEqual(revocationTransition({ outcome: 'refused' }, 1), { state: 'FAILED', event: 'REVOCATION_REFUSED', retry: false });
  assert.equal(revocationTransition({ outcome: 'failed' }, 1).event, 'REVOCATION_FAILED');
});

test('revocation: a look at the published list is read strictly and ends one way', () => {
  const fp = 'c'.repeat(64);
  const ok = parseConfirmResult({ outcome: 'confirmed', fingerprint_sha256: fp, source_url: 'http://crl.example.com/1.crl', revoked_at: '2026-12-30T10:00:00Z', list_issued_at: '2026-12-30T12:00:00Z' });
  assert.deepEqual([ok.outcome, ok.sourceUrl, ok.revokedAt!.toISOString(), ok.listIssuedAt!.toISOString()], ['confirmed', 'http://crl.example.com/1.crl', '2026-12-30T10:00:00.000Z', '2026-12-30T12:00:00.000Z']);
  assert.equal(parseConfirmResult({ outcome: 'unavailable', fingerprint_sha256: '', message: 'no\u0007answer' }).message, 'no answer');
  assert.equal(parseConfirmResult({ outcome: 'not_yet', fingerprint_sha256: fp, source_url: 'https://crl.example.com/1.crl' }).outcome, 'not_yet');
  for (const bad of [null, [], 'confirmed', { outcome: 'done' }, { outcome: 'confirmed' }, { outcome: 'confirmed', fingerprint_sha256: fp, source_url: 'http://c.example/1.crl' },
    { outcome: 'confirmed', fingerprint_sha256: fp, revoked_at: '2026-12-30T10:00:00Z' }, { outcome: 'confirmed', source_url: 'http://c.example/1.crl', revoked_at: '2026-12-30T10:00:00Z' },
    { outcome: 'confirmed', fingerprint_sha256: fp, source_url: 'ldap://c.example/1', revoked_at: '2026-12-30T10:00:00Z' },
    { outcome: 'confirmed', fingerprint_sha256: fp, source_url: 'javascript:alert(1)', revoked_at: '2026-12-30T10:00:00Z' },
    { outcome: 'confirmed', fingerprint_sha256: fp, source_url: 'http://c.example/a b', revoked_at: '2026-12-30T10:00:00Z' },
    { outcome: 'confirmed', fingerprint_sha256: fp, source_url: 'http://c.example/1.crl', revoked_at: 'yesterday' },
    { outcome: 'confirmed', fingerprint_sha256: fp, source_url: 'http://c.example/1.crl', revoked_at: '2026-12-30T10:00:00+01:00' },
    { outcome: 'not_yet', revoked_at: '2026-12-30T10:00:00Z' }, { outcome: 'not_yet', fingerprint_sha256: 'AB' }, { outcome: 'not_yet', confirm_state: 'CONFIRMED' }, { outcome: 'not_yet', message: 7 }]) {
    assert.ok(outcome_(() => parseConfirmResult(bad)), `accepted: ${JSON.stringify(bad)}`);
  }

  // 15 minutes, doubling, at most 12 hours.
  assert.deepEqual([0, 1, 2, 3, 6, 40].map(n => confirmDelayMs(n) / 60000), [15, 30, 60, 120, 720, 720]);
  const hour = 3600000;
  assert.deepEqual(confirmTransition(ok, 1, hour), { state: 'CONFIRMED', event: 'REVOCATION_CONFIRMED', nextInMs: null });
  assert.deepEqual(confirmTransition({ outcome: 'not_published' }, 1, hour), { state: 'NOT_PUBLISHED', event: 'REVOCATION_NOT_PUBLISHED', nextInMs: null });
  assert.deepEqual(confirmTransition({ outcome: 'expired' }, 1, hour), { state: 'EXPIRED', event: 'REVOCATION_CHECK_ENDED', nextInMs: null });
  // Nothing found yet, or no list could be read: look again later, without an event.
  assert.deepEqual(confirmTransition({ outcome: 'not_yet' }, 1, hour), { state: 'PENDING', event: null, nextInMs: 30 * 60000 });
  assert.deepEqual(confirmTransition({ outcome: 'unavailable' }, 2, hour), { state: 'PENDING', event: null, nextInMs: 60 * 60000 });
  // ... but not for ever.
  assert.deepEqual(confirmTransition({ outcome: 'not_yet' }, 20, CONFIRM_GIVE_UP_MS - hour), { state: 'UNCONFIRMED', event: 'REVOCATION_UNCONFIRMED', nextInMs: null });
  assert.equal(confirmTransition(ok, 20, CONFIRM_GIVE_UP_MS * 2).state, 'CONFIRMED', 'a late confirmation still counts');
});

test('revocation: an order is stored, leased to the named runner once, and recorded', { skip }, async () => {
  const { default: pool, initDb } = await import('../src/config/db');
  const { storeRevocation, cancelRevocation, leaseRevocation, reportRevocation, revocationsForHelper, RevocationRefused, leaseConfirmation, reportConfirmation, revocationView } = await import('../src/lib/clmRevocations');
  const { exportClmEvents } = await import('../src/lib/clmEvents');
  await initDb();
  const T = 'clmrevtest';
  const wipe = async () => {
    for (const t of ['clm_revocations', 'clm_jobs', 'clm_grants', 'clm_bindings', 'clm_devices', 'clm_approver_keys', 'clm_job_events']) await pool.query(`DELETE FROM ${t} WHERE tenant_name = $1`, [T]);
  };
  await wipe();

  // A real approver key, so the server checks a real signature.
  const pair = crypto.generateKeyPairSync('ed25519');
  const rawPub = pair.publicKey.export({ format: 'der', type: 'spki' }).subarray(12);
  const kid = crypto.createHash('sha256').update(rawPub).digest('hex');
  const sign = (body: Record<string, unknown>, key = pair.privateKey, keyId = kid): Signed => {
    const text = Buffer.from(canonical(body), 'utf8');
    return { type: 'quarkshield.clm.signed', alg: 'Ed25519', key_id: keyId, body: text.toString('base64'),
      signature: crypto.sign(null, Buffer.concat([Buffer.from('QuarkShield CLM signed object v1\n'), text]), key).toString('base64') };
  };
  await pool.query(`INSERT INTO clm_approver_keys (tenant_name, key_id, public_key, label, status, statement, registered_by) VALUES ($1, $2, $3, 'Approver', 'active', 'x', 'test')`, [T, kid, rawPub.toString('base64')]);
  const H = { id: 'dev_rv_h', tenant: T, role: 'helper' as const, keySha256: 'a'.repeat(64) };
  const R = { id: 'dev_rv_r', tenant: T, role: 'runner' as const, keySha256: 'c'.repeat(64) };
  const R2 = { id: 'dev_rv_r2', tenant: T, role: 'runner' as const, keySha256: 'd'.repeat(64) };
  for (const d of [H, R, R2]) {
    await pool.query(`INSERT INTO clm_devices (id, tenant_name, role, host, public_key, key_sha256, key_protection, enrollment, approver_key_id) VALUES ($1, $2, $3, 'h', 'x', $4, 'software', 'x', $5)`,
      [d.id, T, d.role, d.keySha256, kid]);
  }
  const B = 'bnd_rv_web_0a1b2c';
  await pool.query(`INSERT INTO clm_bindings (id, tenant_name, device_id, label, created_by) VALUES ($1, $2, $3, 'x', 'test')`, [B, T, H.id]);
  await pool.query(`INSERT INTO clm_grants (binding_id, version, grant_id, tenant_name, body, body_sha256, signature, approver_key_id, runner_keys, expires_at, created_by)
                    VALUES ($1, 1, 'grt_01', $2, 'x', 'x', 'x', $3, $4, now() + interval '30 days', 'test')`, [B, T, kid, [R.keySha256]]);

  const oldPem = leafCert(), inUsePem = leafCert();
  const inUse = namesOf(inUsePem);
  await pool.query(`UPDATE clm_bindings SET installed_fingerprint = $2, installed_cert_pem = $3 WHERE id = $1`, [B, inUse.fingerprintSha256, inUsePem]);
  const t0 = new Date(Math.floor(Date.now() / 1000) * 1000);
  const iso = (d: Date) => d.toISOString().replace(/\.\d{3}Z$/, 'Z');
  const orderBody = (id: string, pem: string, change: Record<string, unknown> = {}) => ({
    type: REVOCATION_TYPE, order_id: id, tenant: T, binding_id: B, fingerprint_sha256: namesOf(pem).fingerprintSha256, serial: namesOf(pem).serial,
    reason: 'key_compromise', ca: { connector: 'letsencrypt-prod', directory_url: 'https://acme-v02.api.letsencrypt.org/directory' },
    revoke_in_use: false, issued_at: iso(t0), expires_at: iso(new Date(t0.getTime() + 7 * 86400000)), ...change,
  });
  const by = { email: 'admin@example.com', actor: 'user:admin@example.com' };
  const refused = async (p: Promise<unknown>, status: number, text: RegExp) => {
    await assert.rejects(p, (e: any) => e instanceof RevocationRefused && e.status === status && text.test(e.message));
  };

  // Refusals at upload.
  const other = crypto.generateKeyPairSync('ed25519');
  await refused(storeRevocation(T, { order: sign(orderBody('rev_x1', oldPem), other.privateKey), certificatePem: oldPem }, by), 400, /signature does not match/);
  await refused(storeRevocation(T, { order: sign(orderBody('rev_x2', oldPem), pair.privateKey, 'f'.repeat(64)), certificatePem: oldPem }, by), 400, /active approver key/);
  await refused(storeRevocation(T, { order: sign(orderBody('rev_x3', oldPem, { tenant: 'othertenant' })), certificatePem: oldPem }, by), 400, /for tenant/);
  await refused(storeRevocation(T, { order: sign(orderBody('rev_x4', oldPem, { binding_id: 'bnd_rv_nope_0a1b2c' })), certificatePem: oldPem }, by), 400, /no binding/);
  await refused(storeRevocation(T, { order: sign(orderBody('rev_x5', oldPem, { issued_at: iso(new Date(t0.getTime() - 9 * 86400000)), expires_at: iso(new Date(t0.getTime() - 86400000)) })), certificatePem: oldPem }, by), 400, /has expired/);
  await refused(storeRevocation(T, { order: sign(orderBody('rev_x6', oldPem)) }, by), 400, /no record of that certificate/);
  await refused(storeRevocation(T, { order: sign(orderBody('rev_x7', oldPem)), certificatePem: inUsePem }, by), 400, /not the one the revocation order names/);
  // The certificate in service is revoked only when the approver signed for exactly that.
  await refused(storeRevocation(T, { order: sign(orderBody('rev_x8', inUsePem)) }, by), 409, /presents this certificate today/);
  assert.equal((await pool.query(`SELECT COUNT(*)::int AS n FROM clm_revocations WHERE tenant_name = $1`, [T])).rows[0].n, 0);

  const signed1 = sign(orderBody('rev_ok1', oldPem));
  const stored = await storeRevocation(T, { order: signed1, certificatePem: oldPem }, by);
  assert.deepEqual([stored.alreadyOnRecord, stored.revocation.state, stored.revocation.reason], [false, 'QUEUED', 'key_compromise']);
  assert.equal((await storeRevocation(T, { order: signed1, certificatePem: oldPem }, by)).alreadyOnRecord, true, 'the same upload twice changes nothing');
  await refused(storeRevocation(T, { order: sign(orderBody('rev_ok1', oldPem, { reason: 'superseded' })), certificatePem: oldPem }, by), 409, /already uses this order ID/);
  await refused(storeRevocation(T, { order: sign(orderBody('rev_ok1b', oldPem)), certificatePem: oldPem }, by), 409, /already waiting/);

  // The helper of the binding is told. Another role gets nothing from that list.
  const forHelper = await revocationsForHelper(H);
  assert.deepEqual(forHelper.map(x => x.signed), [signed1], 'the helper gets the very bytes the approver signed');
  assert.deepEqual(await revocationsForHelper(R), []);

  // Only the runner the grant names gets the order, and only once.
  assert.equal(await leaseRevocation(H), null);
  assert.equal(await leaseRevocation(R2), null);
  assert.equal(await leaseRevocation({ ...R, tenant: 'othertenant' }), null);
  const leases = (await Promise.all(Array.from({ length: 8 }, () => leaseRevocation(R)))).filter(Boolean);
  assert.equal(leases.length, 1);
  assert.deepEqual([leases[0]!.id, leases[0]!.signed], ['rev_ok1', signed1]);
  assert.equal(namesOf(leases[0]!.certificate_pem).fingerprintSha256, namesOf(oldPem).fingerprintSha256);
  await refused(cancelRevocation(T, 'rev_ok1', by.actor), 409, /carrying this order out now/);

  const fp = namesOf(oldPem).fingerprintSha256;
  await refused(reportRevocation(R2, 'rev_ok1', { outcome: 'done', fingerprintSha256: fp }), 409, /does not hold a lease/);
  await refused(reportRevocation(R, 'rev_ok1', { outcome: 'done', fingerprintSha256: inUse.fingerprintSha256 }), 400, /not that of the certificate/);
  // A retry waits, then the order is offered again.
  assert.equal((await reportRevocation(R, 'rev_ok1', { outcome: 'retry', errorCode: 'ca_rate_limited', retryAfterSeconds: 120 })).state, 'QUEUED');
  assert.equal(await leaseRevocation(R), null);
  const later = new Date(Date.now() + 3600000);
  assert.equal((await leaseRevocation(R, later))!.id, 'rev_ok1');
  assert.equal((await reportRevocation(R, 'rev_ok1', { outcome: 'done', fingerprintSha256: fp, alreadyRevoked: false }, later)).state, 'REQUESTED');
  await refused(reportRevocation(R, 'rev_ok1', { outcome: 'done', fingerprintSha256: fp }, later), 409, /does not hold a lease/);
  await refused(cancelRevocation(T, 'rev_ok1', by.actor), 409, /cannot be withdrawn/);
  assert.equal((await revocationsForHelper(H)).length, 1, 'a revoked certificate stays on the helper list');

  // With the approver's explicit word, the certificate in service can be ordered revoked, and withdrawn while it waits.
  const signed2 = sign(orderBody('rev_ok2', inUsePem, { revoke_in_use: true, reason: 'cessation_of_operation' }));
  assert.equal((await storeRevocation(T, { order: signed2 }, by)).revocation.revokeInUse, true);
  await refused(cancelRevocation('othertenant', 'rev_ok2', by.actor), 404, /No revocation order/);
  assert.equal((await cancelRevocation(T, 'rev_ok2', by.actor)).state, 'CANCELLED');
  assert.equal(await leaseRevocation(R, later), null);
  assert.equal((await revocationsForHelper(H)).length, 1, 'a withdrawn order leaves the helper list');

  // An order nobody carried out in time is closed.
  const signed3 = sign(orderBody('rev_ok3', inUsePem, { revoke_in_use: true }));
  await storeRevocation(T, { order: signed3 }, by);
  assert.equal(await leaseRevocation(R, new Date(t0.getTime() + 8 * 86400000)), null);
  assert.deepEqual((await pool.query(`SELECT state, error_code FROM clm_revocations WHERE id = 'rev_ok3'`)).rows[0], { state: 'FAILED', error_code: 'order_expired' });

  // ---- Confirmation: has the authority published the revocation? ----
  const viewOf = async (id: string) => revocationView((await pool.query(`SELECT * FROM clm_revocations WHERE id = $1`, [id])).rows[0]);
  const at = (ms: number) => new Date(later.getTime() + ms);
  const min = 60000;
  let c = (await viewOf('rev_ok1')).confirmation!;
  assert.deepEqual([c.state, c.checks, new Date(c.nextCheckAt).getTime()], ['PENDING', 0, later.getTime() + 15 * min], 'the first look is 15 minutes after the request was accepted');
  assert.equal((await viewOf('rev_ok2')).confirmation, null, 'an order that was never carried out has nothing to confirm');
  assert.equal((await viewOf('rev_ok3')).confirmation, null);

  // Not due yet; then only the runner the grant names gets it, and only once.
  assert.equal(await leaseConfirmation(R, at(10 * min)), null);
  assert.equal(await leaseConfirmation(H, at(20 * min)), null);
  assert.equal(await leaseConfirmation(R2, at(20 * min)), null);
  assert.equal(await leaseConfirmation({ ...R, tenant: 'othertenant' }, at(20 * min)), null);
  const looks = (await Promise.all(Array.from({ length: 8 }, () => leaseConfirmation(R, at(20 * min))))).filter(Boolean);
  assert.equal(looks.length, 1);
  assert.deepEqual([looks[0]!.id, looks[0]!.signed], ['rev_ok1', signed1], 'the runner gets the bytes the approver signed');
  assert.equal(namesOf(looks[0]!.certificate_pem).fingerprintSha256, fp);

  await refused(reportConfirmation(R2, 'rev_ok1', { outcome: 'not_yet' }, at(21 * min)), 409, /does not hold a lease/);
  await refused(reportConfirmation(R, 'rev_ok2', { outcome: 'not_yet' }, at(21 * min)), 409, /does not hold a lease/);
  await refused(reportConfirmation(R, 'rev_ok1', { outcome: 'confirmed', fingerprintSha256: inUse.fingerprintSha256, sourceUrl: 'http://c.example/1.crl', revokedAt: at(0) }, at(21 * min)), 400, /not that of the certificate/);
  await refused(reportConfirmation(R, 'rev_ok1', { outcome: 'confirmed', fingerprintSha256: fp, sourceUrl: 'http://c.example/1.crl', revokedAt: at(3 * 86400000) }, at(21 * min)), 400, /in the future/);

  // Not in the list yet: looked for again later, and no event is written.
  const eventsBefore = (await exportClmEvents(T)).events.length;
  assert.equal((await reportConfirmation(R, 'rev_ok1', { outcome: 'not_yet', fingerprintSha256: fp, sourceUrl: 'http://c.example/1.crl', message: 'the list does not hold the certificate' }, at(21 * min))).confirmation, 'PENDING');
  c = (await viewOf('rev_ok1')).confirmation!;
  assert.deepEqual([c.state, c.checks, new Date(c.nextCheckAt).getTime(), c.message, c.source], ['PENDING', 1, at(51 * min).getTime(), 'the list does not hold the certificate', 'http://c.example/1.crl']);
  assert.equal((await exportClmEvents(T)).events.length, eventsBefore);
  await refused(reportConfirmation(R, 'rev_ok1', { outcome: 'not_yet' }, at(22 * min)), 409, /does not hold a lease/);
  assert.equal(await leaseConfirmation(R, at(40 * min)), null);

  // A lease that was never reported runs out and the check is offered again.
  assert.equal((await leaseConfirmation(R, at(60 * min)))!.id, 'rev_ok1');
  assert.equal(await leaseConfirmation(R, at(61 * min)), null);
  assert.equal((await leaseConfirmation(R, at(75 * min)))!.id, 'rev_ok1');
  assert.equal((await reportConfirmation(R, 'rev_ok1', { outcome: 'confirmed', fingerprintSha256: fp, sourceUrl: 'http://c.example/1.crl', revokedAt: at(5 * min), listIssuedAt: at(70 * min) }, at(76 * min))).confirmation, 'CONFIRMED');
  c = (await viewOf('rev_ok1')).confirmation!;
  assert.deepEqual([c.state, c.checks, c.nextCheckAt, new Date(c.revokedAt).getTime(), c.source, c.message, new Date(c.closedAt).getTime()],
    ['CONFIRMED', 2, null, at(5 * min).getTime(), 'http://c.example/1.crl', null, at(76 * min).getTime()]);
  assert.equal(await leaseConfirmation(R, at(86400000)), null, 'a confirmed revocation is not looked for again');
  await refused(reportConfirmation(R, 'rev_ok1', { outcome: 'not_yet' }, at(77 * min)), 409, /does not hold a lease/);

  // A second certificate: the authority said it was revoked before, so it is looked for at once; it names no list.
  const pem4 = leafCert(), fp4 = namesOf(pem4).fingerprintSha256;
  await storeRevocation(T, { order: sign(orderBody('rev_ok4', pem4)), certificatePem: pem4 }, by);
  assert.equal((await leaseRevocation(R))!.id, 'rev_ok4');
  const t4 = new Date();
  await reportRevocation(R, 'rev_ok4', { outcome: 'done', fingerprintSha256: fp4, alreadyRevoked: true }, t4);
  assert.equal((await leaseConfirmation(R, new Date(t4.getTime() + 1000)))!.id, 'rev_ok4');
  assert.equal((await reportConfirmation(R, 'rev_ok4', { outcome: 'not_published', fingerprintSha256: fp4, message: 'the certificate names no revocation list' }, new Date(t4.getTime() + 2000))).confirmation, 'NOT_PUBLISHED');
  assert.equal(await leaseConfirmation(R, new Date(t4.getTime() + 86400000)), null);

  // A third: never seen in a list. After the time allowed it is marked, not left waiting.
  const pem5 = leafCert(), fp5 = namesOf(pem5).fingerprintSha256;
  await storeRevocation(T, { order: sign(orderBody('rev_ok5', pem5)), certificatePem: pem5 }, by);
  assert.equal((await leaseRevocation(R))!.id, 'rev_ok5');
  const t5 = new Date();
  await reportRevocation(R, 'rev_ok5', { outcome: 'done', fingerprintSha256: fp5 }, t5);
  const day = 86400000;
  assert.equal((await leaseConfirmation(R, new Date(t5.getTime() + 6.99 * day)))!.id, 'rev_ok5');
  assert.equal((await reportConfirmation(R, 'rev_ok5', { outcome: 'unavailable', message: 'HTTP status 503' }, new Date(t5.getTime() + 6.99 * day + 1000))).confirmation, 'UNCONFIRMED');
  c = (await viewOf('rev_ok5')).confirmation!;
  assert.deepEqual([c.state, c.nextCheckAt], ['UNCONFIRMED', null]);
  assert.match(c.message, /within 7 days; last answer: HTTP status 503/);

  // A fourth: no runner ever looks (the grant no longer names one). The next runner to ask closes it.
  const pem6 = leafCert(), fp6 = namesOf(pem6).fingerprintSha256;
  await storeRevocation(T, { order: sign(orderBody('rev_ok6', pem6)), certificatePem: pem6 }, by);
  assert.equal((await leaseRevocation(R))!.id, 'rev_ok6');
  const t6 = new Date();
  await reportRevocation(R, 'rev_ok6', { outcome: 'done', fingerprintSha256: fp6 }, t6);
  assert.equal(await leaseConfirmation(R2, new Date(t6.getTime() + 8 * day)), null);
  assert.equal((await viewOf('rev_ok6')).confirmation!.state, 'UNCONFIRMED');

  const log = await exportClmEvents(T);
  verifyChain(log);
  const types = log.events.map(e => e.event_type);
  assert.deepEqual(types.filter(x => x === 'REVOCATION_CONFIRMED').length, 1);
  const confirmed = JSON.parse(log.events.find(e => e.event_type === 'REVOCATION_CONFIRMED')!.body);
  assert.deepEqual([confirmed.order_id, confirmed.source_url, confirmed.checks, log.events.find(e => e.event_type === 'REVOCATION_CONFIRMED')!.actor], ['rev_ok1', 'http://c.example/1.crl', 2, 'device:dev_rv_r']);
  for (const want of ['REVOCATION_ORDERED', 'REVOCATION_LEASED', 'REVOCATION_RETRY', 'REVOCATION_REQUESTED', 'REVOCATION_CANCELLED', 'REVOCATION_FAILED',
    'REVOCATION_CONFIRMED', 'REVOCATION_NOT_PUBLISHED', 'REVOCATION_UNCONFIRMED']) {
    assert.ok(types.includes(want), `no ${want} event`);
  }
  assert.ok(log.events.every(e => !e.body.includes('BEGIN CERTIFICATE')), 'the log holds fingerprints, not certificates');
  await wipe();
});

// ---- Hybrid key exchange ----------------------------------------------------------------

test('key exchange: a grant of its own kind, read strictly', () => {
  const signed = V.cases.find(c => c.name === 'good key exchange grant')!.signed;
  const g = verifyGrant(parseSigned(JSON.stringify(signed)), approver);
  assert.equal(g.kind, 'key_exchange');
  assert.deepEqual(g.kex, { profile: 'kex-hybrid-default', classicalClients: 'allowed' });
  assert.deepEqual([g.runnerKeySha256, g.ca.connector, g.renewal.maxOrdersPerSevenDays, g.target.action], [[], '', 3, 'nginx.reload']);
  // The groups are what the helper writes; both sides derive them from the profile alone.
  assert.equal(kexGroupList(g.kex!), 'X25519MLKEM768:X25519:prime256v1');
  assert.equal(kexGroupList({ profile: 'kex-hybrid-default', classicalClients: 'refused' }), 'X25519MLKEM768');
  assert.equal(kexGroupList({ profile: 'kex-cnsa2', classicalClients: 'allowed' }), 'SecP384r1MLKEM1024:secp384r1');
  assert.equal(kexGroupList({ profile: 'kex-cnsa2', classicalClients: 'refused' }), 'SecP384r1MLKEM1024');
  // No runner may act under it, and the helper it names may.
  assert.equal(outcome(() => checkGrantDevice(g, 'examplecorp', 'helper', V.helper_key_sha256)), null);
  assert.notEqual(outcome(() => checkGrantDevice(g, 'examplecorp', 'runner', V.runner_key_sha256)), null);

  // A binding keeps its kind for good.
  const cert = goodGrant!;
  assert.match(outcome(() => checkGrantSuccession(g, { version: 1, bodySha256: 'x' })) || '', /certificate grant on record, and a key_exchange grant/);
  assert.match(outcome(() => checkGrantSuccession(g, { version: 1, bodySha256: 'x', kind: 'certificate' })) || '', /use a binding of its own/);
  assert.match(outcome(() => checkGrantSuccession(cert, { version: 1, bodySha256: 'x', kind: 'key_exchange' })) || '', /key_exchange grant on record, and a certificate grant/);
  assert.equal(outcome(() => checkGrantSuccession(g, null)), null);
  assert.equal(outcome(() => checkGrantSuccession(g, { version: 1, bodySha256: g.bodySha256, kind: 'key_exchange' })), null);

  // Jobs: the kind of the job must be that of the grant, and a key exchange has no key or order step.
  const job = (kind: string, step: string) => parseJob(JSON.stringify({ job_id: 'job_01', binding_id: g.bindingId, grant_id: g.grantId, grant_version: 1,
    kind, step, trigger: 'manual', lease_expires_at: '2027-01-10T00:15:00Z' }));
  for (const step of ['DEPLOY', 'VERIFY', 'CLEANUP']) assert.equal(outcome(() => checkJob(job('key_exchange', step), g, now)), null, step);
  assert.match(outcome(() => checkJob(job('certificate', 'DEPLOY'), g, now)) || '', /the grant on record is a key_exchange grant/);
  assert.match(outcome(() => checkJob(job('key_exchange', 'ORDER'), g, now)) || '', /has no step ORDER/);
  assert.match(outcome(() => checkJob(job('key_exchange', 'GENERATE_KEY_AND_CSR'), g, now)) || '', /has no step GENERATE_KEY_AND_CSR/);
});

test('key exchange: results, event names and the schedule', () => {
  assert.equal(parseResult({ step: 'VERIFY', outcome: 'done', key_exchange_group: 'X25519MLKEM768' }).keyExchangeGroup, 'X25519MLKEM768');
  for (const bad of ['', 'X25519; ssl_protocols SSLv3', 'a'.repeat(41), 7, null]) {
    assert.match(outcome_(() => parseResult({ step: 'VERIFY', outcome: 'done', key_exchange_group: bad })) || '', /key_exchange_group/);
  }
  assert.deepEqual(['CERT_DEPLOYED', 'CERT_VERIFIED', 'JOB_CLOSED', 'JOB_ROLLED_BACK'].map(e => eventForKind('key_exchange', e)), ['KEX_APPLIED', 'KEX_VERIFIED', 'JOB_CLOSED', 'JOB_ROLLED_BACK']);
  assert.deepEqual(['CERT_DEPLOYED', 'CERT_VERIFIED'].map(e => eventForKind('certificate', e)), ['CERT_DEPLOYED', 'CERT_VERIFIED']);
  // The first step of a key exchange job is the one on the host, and it can only end done, rolled back or needing attention.
  assert.equal(nextStep('ISSUED'), 'DEPLOY');
  assert.equal(transition('ISSUED', 'DEPLOY', 'rolled_back').state, 'ROLLED_BACK');
  assert.notEqual(outcome_(() => transition('ISSUED', 'DEPLOY', 'failed')), null);

  // Nothing about a key exchange comes due: the scheduler leaves such a binding alone.
  const facts: ScheduleFacts = { kind: 'key_exchange', licensed: true, paused: false, managedBy: 'clm', deviceActive: true, grantProblem: null,
    fraction: 0, maxOrdersPerSevenDays: 3, runnerActive: false, installed: null, activeJobId: null, recentJobs: 0, ended: [] };
  const at = new Date('2027-03-03T12:00:00Z');
  assert.deepEqual([decideSchedule(facts, at).status, decideSchedule(facts, at).reason], ['off', 'a key exchange change is started by hand; it has no schedule']);
  assert.match(decideSchedule({ ...facts, activeJobId: 'job_1' }, at).reason, /key exchange change is in progress/);
  assert.equal(decideSchedule({ ...facts, grantProblem: 'the grant has expired' }, at).reason, 'the grant has expired');
  assert.deepEqual(Object.keys(activityDetails(JSON.stringify({ kind: 'key_exchange', profile: 'kex-cnsa2', classical_clients: 'refused', key_exchange_group: 'SecP384r1MLKEM1024', directive: 'x' }))).sort(),
    ['classical_clients', 'key_exchange_group', 'kind', 'profile']);
});

test('key exchange: a job starts at the host step, waits for a window, and is recorded under its own names', { skip }, async () => {
  const { default: pool, initDb } = await import('../src/config/db');
  const { leaseNextJob, reportJobResult, startJob, JobRefused } = await import('../src/lib/clmJobStore');
  const { runClmScheduler, bindingSchedules } = await import('../src/lib/clmScheduler');
  const { exportClmEvents } = await import('../src/lib/clmEvents');
  await initDb();
  const T = 'clmkextest';
  const wipe = async () => {
    for (const t of ['clm_jobs', 'clm_grants', 'clm_bindings', 'clm_devices', 'clm_approver_keys', 'clm_job_events', 'clm_licenses']) await pool.query(`DELETE FROM ${t} WHERE tenant_name = $1`, [T]);
  };
  await wipe();
  // The good key exchange grant of the shared cases: three changes a week, windows on SAT and SUN 01:00 to 05:00 UTC.
  const signed = V.cases.find(c => c.name === 'good key exchange grant')!.signed;
  const body = Buffer.from(signed.body, 'base64').toString('latin1');
  const H = { id: 'dev_kx_h', tenant: T, role: 'helper' as const, keySha256: V.helper_key_sha256 };
  const R = { id: 'dev_kx_r', tenant: T, role: 'runner' as const, keySha256: V.runner_key_sha256 };
  await pool.query(`INSERT INTO clm_approver_keys (tenant_name, key_id, public_key, label, status, statement, registered_by) VALUES ($1, 'k1', 'x', 'Approver', 'active', 'x', 'test')`, [T]);
  for (const d of [H, R]) {
    await pool.query(`INSERT INTO clm_devices (id, tenant_name, role, host, public_key, key_sha256, key_protection, enrollment, approver_key_id) VALUES ($1, $2, $3, 'h', 'x', $4, 'software', 'x', 'k1')`,
      [d.id, T, d.role, d.keySha256]);
  }
  const B = 'bnd_kx_listener';
  await pool.query(`INSERT INTO clm_bindings (id, tenant_name, device_id, label, created_by) VALUES ($1, $2, $3, 'x', 'test')`, [B, T, H.id]);
  await pool.query(`INSERT INTO clm_grants (binding_id, version, grant_id, tenant_name, body, body_sha256, signature, approver_key_id, runner_keys, expires_at, created_by, kind)
                    VALUES ($1, 1, 'grt_kex_01', $2, $3, 'x', 'x', 'k1', '{}', '2027-12-16T00:00:00Z', 'test', 'key_exchange')`, [B, T, body]);
  await pool.query(`INSERT INTO clm_licenses (tenant_name, plan, status, max_bindings, max_devices, expires_at, granted_by, updated_by) VALUES ($1, 'pilot', 'active', 10, 10, '2028-01-01T00:00:00Z', 'test', 'test')`, [T]);
  const by = { trigger: 'manual' as const, createdBy: 'admin@example.com', actor: 'user:admin@example.com' };
  const start = (at: Date, trigger: 'manual' | 'expiry' = 'manual') => startJob(pool as any, T, B, { ...by, trigger }, at);
  const refusal = async (p: Promise<unknown>) => { const r = await p as { refusal?: [number, string] }; assert.ok(r.refusal, 'started, but it must be refused'); return r.refusal!; };

  // Wednesday: no schedule, and the scheduler starts nothing for the binding.
  const wed = new Date('2027-03-03T12:00:00Z');
  assert.deepEqual([(await bindingSchedules(T, wed)).get(B)!.status, (await bindingSchedules(T, wed)).get(B)!.reason], ['off', 'a key exchange change is started by hand; it has no schedule']);
  assert.deepEqual((await runClmScheduler(wed)).started.filter(s => s.tenant === T), []);
  assert.deepEqual(await refusal(start(wed, 'expiry')), [409, 'A key exchange change is started by hand.']);

  // Started by hand, with no runner in the grant. The job has no key or order step.
  const started = await start(wed) as { job: any };
  const J = started.job.id;
  assert.deepEqual([started.job.kind, started.job.state, started.job.trigger], ['key_exchange', 'ISSUED', 'manual']);
  assert.deepEqual(await refusal(start(wed)), [409, `This binding already has a change in progress (${J}).`]);
  assert.match((await bindingSchedules(T, wed)).get(B)!.reason, /key exchange change is in progress/);

  // Outside the maintenance windows of the grant nothing is handed out. A runner never gets it.
  assert.equal(await leaseNextJob(H, wed), null);
  assert.equal((await pool.query(`SELECT not_before FROM clm_jobs WHERE id = $1`, [J])).rows[0].not_before.toISOString(), '2027-03-06T01:00:00.000Z');
  const sat = new Date('2027-03-06T02:00:00Z');
  assert.equal(await leaseNextJob(R, sat), null);
  const leased = (await leaseNextJob(H, sat))!;
  assert.deepEqual([leased.job.kind, leased.job.step, leased.job.job_id, leased.data], ['key_exchange', 'DEPLOY', J, {}]);
  parseJob(canonical(leased.job));

  // The helper reports the group, never a certificate.
  const refused = async (input: any) => { await assert.rejects(reportJobResult(H, J, input, sat), (e: any) => e instanceof JobRefused && e.status === 400); };
  await refused({ step: 'DEPLOY', outcome: 'done' });
  await refused({ step: 'DEPLOY', outcome: 'done', keyExchangeGroup: 'X25519MLKEM768', fingerprintSha256: 'a'.repeat(64) });
  await refused({ step: 'DEPLOY', outcome: 'failed', errorCode: 'x' });
  assert.equal((await reportJobResult(H, J, { step: 'DEPLOY', outcome: 'done', keyExchangeGroup: 'X25519MLKEM768' }, sat)).state, 'DEPLOYED');
  assert.equal((await leaseNextJob(H, sat))!.job.step, 'VERIFY');
  assert.equal((await reportJobResult(H, J, { step: 'VERIFY', outcome: 'done', keyExchangeGroup: 'X25519MLKEM768' }, sat)).state, 'VERIFIED');
  assert.equal((await leaseNextJob(H, sat))!.job.step, 'CLEANUP');
  assert.equal((await reportJobResult(H, J, { step: 'CLEANUP', outcome: 'done' }, sat)).state, 'CLOSED');
  // The binding holds no certificate afterwards.
  assert.equal((await pool.query(`SELECT installed_fingerprint FROM clm_bindings WHERE id = $1`, [B])).rows[0].installed_fingerprint, null);

  // A second change that the helper rolls back at the check, and a third. The grant allows three a week.
  const J2 = ((await start(sat)) as { job: any }).job.id;
  await leaseNextJob(H, sat);
  await reportJobResult(H, J2, { step: 'DEPLOY', outcome: 'done', keyExchangeGroup: 'X25519MLKEM768' }, sat);
  await leaseNextJob(H, sat);
  assert.equal((await reportJobResult(H, J2, { step: 'VERIFY', outcome: 'rolled_back', errorCode: 'kex_not_as_granted', message: 'the listener declined a handshake that offered only X25519MLKEM768' }, sat)).state, 'ROLLED_BACK');
  const row2 = (await pool.query(`SELECT state, active, error_code FROM clm_jobs WHERE id = $1`, [J2])).rows[0];
  assert.deepEqual([row2.state, row2.active, row2.error_code], ['ROLLED_BACK', false, 'kex_not_as_granted']);
  const J3 = ((await start(sat)) as { job: any }).job.id;
  await leaseNextJob(H, sat);
  assert.equal((await reportJobResult(H, J3, { step: 'DEPLOY', outcome: 'rolled_back', errorCode: 'openssl_too_old', message: 'x' }, sat)).state, 'ROLLED_BACK');
  assert.deepEqual(await refusal(start(sat)), [429, 'A key exchange change cannot start: the grant allows 3 in 7 days, and 3 were started.']);

  const events = (await exportClmEvents(T)).events;
  const types = events.map((e: any) => e.event_type);
  for (const want of ['JOB_SCHEDULED', 'JOB_LEASED', 'KEX_APPLIED', 'KEX_VERIFIED', 'JOB_CLOSED', 'JOB_ROLLED_BACK']) assert.ok(types.includes(want), `no ${want} event`);
  for (const not of ['CERT_DEPLOYED', 'CERT_VERIFIED', 'CERT_ISSUED', 'KEY_GENERATED']) assert.ok(!types.includes(not), `a ${not} event was recorded for a key exchange job`);
  const applied = JSON.parse(events.find((e: any) => e.event_type === 'KEX_APPLIED')!.body);
  assert.deepEqual([applied.key_exchange_group, applied.binding_id], ['X25519MLKEM768', B]);
  const scheduled = JSON.parse(events.find((e: any) => e.event_type === 'JOB_SCHEDULED')!.body);
  assert.deepEqual([scheduled.kind, scheduled.profile, scheduled.classical_clients], ['key_exchange', 'kex-hybrid-default', 'allowed']);
  await wipe();
});
