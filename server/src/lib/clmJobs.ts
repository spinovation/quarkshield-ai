/**
 * CLM job rules: the states a job moves through, which device carries out each step,
 * and what each reported outcome does. Nothing here touches the database.
 *
 *   SCHEDULED -> KEY_READY -> ORDERED -> ISSUED -> DEPLOYED -> VERIFIED -> CLOSED
 *
 * A job is a pointer to a grant. It carries no names, paths, commands or algorithms.
 * The server passes two pieces of public material between devices: the signing request
 * from the helper to the runner, and the issued certificate from the runner to the
 * helper. Each device checks what it receives against the grant before using it.
 */
import crypto from 'crypto';
import { ClmError, JobStep, stepRole } from './clmAuthority';

export const JOB_STATES = ['SCHEDULED', 'KEY_READY', 'ORDERED', 'ISSUED', 'DEPLOYED', 'VERIFIED', 'CLOSED',
  'RETRY_WAIT', 'FAILED', 'ROLLED_BACK', 'NEEDS_ATTENTION', 'CANCELLED'] as const;
export type JobState = typeof JOB_STATES[number];

export const OUTCOMES = ['done', 'progress', 'retry', 'released', 'failed', 'rolled_back', 'needs_attention', 'refused'] as const;
export type Outcome = typeof OUTCOMES[number];

/** A lease is short. A device that needs longer reports progress, which extends it. */
export const LEASE_MS = 10 * 60 * 1000;
/** How many times one step may be leased before the job is failed. */
export const MAX_ATTEMPTS = 6;
const RETRY_BASE_MS = 60 * 1000;
const RETRY_MAX_MS = 24 * 3600 * 1000;

const refuse = (msg: string): never => { throw new ClmError(msg); };

/** The step a device carries out when a job is in this state, or null when nothing is pending. */
export const nextStep = (state: JobState): JobStep | null => {
  switch (state) {
    case 'SCHEDULED': return 'GENERATE_KEY_AND_CSR';
    case 'KEY_READY': case 'ORDERED': return 'ORDER';
    case 'ISSUED': return 'DEPLOY';
    case 'DEPLOYED': return 'VERIFY';
    case 'VERIFIED': return 'CLEANUP';
    default: return null;
  }
};

/** The states a device of this role may lease from. */
export const leasableStates = (role: 'helper' | 'runner'): JobState[] =>
  (JOB_STATES as readonly JobState[]).filter(s => { const step = nextStep(s); return !!step && stepRole(step) === role; });

/** Whether an administrator may still cancel. Once the new certificate is being switched in, the helper must finish. */
export const cancellable = (state: JobState): boolean =>
  ['SCHEDULED', 'KEY_READY', 'ORDERED', 'ISSUED', 'RETRY_WAIT', 'NEEDS_ATTENTION'].includes(state);

/** True from the moment the helper starts switching certificates on the host. */
export const midSwitch = (state: JobState): boolean => state === 'DEPLOYED' || state === 'VERIFIED';

export interface Transition {
  state: JobState;
  /** The state to return to after a wait. Only set with RETRY_WAIT. */
  resumeState: JobState | null;
  /** False once the job no longer blocks a new job on the same binding. */
  active: boolean;
  /** True when the device keeps the lease (progress). */
  keepLease: boolean;
  /** True when the next lease starts counting attempts again. */
  resetAttempts: boolean;
  event: string;
}

const DONE: Record<JobStep, { state: JobState; event: string }> = {
  GENERATE_KEY_AND_CSR: { state: 'KEY_READY', event: 'KEY_GENERATED' },
  ORDER: { state: 'ISSUED', event: 'CERT_ISSUED' },
  DEPLOY: { state: 'DEPLOYED', event: 'CERT_DEPLOYED' },
  VERIFY: { state: 'VERIFIED', event: 'CERT_VERIFIED' },
  CLEANUP: { state: 'CLOSED', event: 'JOB_CLOSED' },
};

/**
 * What a reported outcome does to a job. Throws ClmError when the step is not the one
 * pending, or the outcome is not allowed for that step.
 *
 * A failure after the certificate switch has started can never be reported as a plain
 * "failed": the helper must say whether the old certificate is back in place
 * (rolled_back) or a person has to look (needs_attention).
 */
export const transition = (state: JobState, step: JobStep, outcome: Outcome): Transition => {
  const pending = nextStep(state);
  if (!pending) return refuse(`a job in state ${state} has no step to report`);
  if (pending !== step) return refuse(`the job is waiting for ${pending}, not ${step}`);
  const stay = { state, resumeState: null, active: true, keepLease: false, resetAttempts: false };
  switch (outcome) {
    case 'done':
      return { ...stay, state: DONE[step].state, active: DONE[step].state !== 'CLOSED', resetAttempts: true, event: DONE[step].event };
    case 'progress':
      // The runner has placed the order and is waiting for the CA. Any other step just keeps its lease.
      return state === 'KEY_READY'
        ? { ...stay, state: 'ORDERED', keepLease: true, event: 'CERT_ORDERED' }
        : { ...stay, keepLease: true, event: '' };
    case 'released':
      return { ...stay, event: '' };
    case 'retry':
      if (midSwitch(state)) return refuse('a step on the host cannot be left half done: report rolled_back or needs_attention');
      return { ...stay, state: 'RETRY_WAIT', resumeState: state, event: 'JOB_RETRY' };
    case 'failed':
      if (step !== 'GENERATE_KEY_AND_CSR' && step !== 'ORDER') return refuse(`${step} cannot simply fail: report rolled_back or needs_attention`);
      return { ...stay, state: 'FAILED', active: false, event: 'JOB_FAILED' };
    case 'rolled_back':
      if (step !== 'DEPLOY' && step !== 'VERIFY') return refuse(`${step} has nothing to roll back`);
      return { ...stay, state: 'ROLLED_BACK', active: false, event: 'JOB_ROLLED_BACK' };
    case 'needs_attention':
      if (step !== 'DEPLOY' && step !== 'VERIFY' && step !== 'CLEANUP') return refuse(`${step} cannot need attention: report failed or retry`);
      // Stays active: no new job starts on this binding until an administrator has looked.
      return { ...stay, state: 'NEEDS_ATTENTION', event: 'JOB_NEEDS_ATTENTION' };
    case 'refused':
      // The device checked the job against its own copy of the grant and said no. That is
      // either a stale grant on the device or a console that asked for something it may not.
      return { ...stay, state: 'NEEDS_ATTENTION', event: 'JOB_REFUSED_BY_DEVICE' };
    default:
      return refuse('unknown outcome');
  }
};

/** How long to wait before a retry: doubling from one minute, never less than the CA asked for, at most a day. */
export const retryDelayMs = (attempt: number, retryAfterSeconds?: number): number => {
  const backoff = RETRY_BASE_MS * 2 ** Math.max(0, Math.min(attempt - 1, 12));
  const asked = Number.isFinite(retryAfterSeconds) && retryAfterSeconds! > 0 ? retryAfterSeconds! * 1000 : 0;
  return Math.min(RETRY_MAX_MS, Math.max(backoff, asked));
};

/** The names in an issued certificate that the grant does not allow. Empty means the certificate is as granted. */
export const namesOutsideGrant = (subjectAltName: string | undefined, grantNames: string[]): string[] => {
  const allowed = new Set(grantNames.map(n => n.toLowerCase()));
  const entries = String(subjectAltName || '').split(',').map(s => s.trim()).filter(Boolean);
  if (!entries.length) return ['(no names)'];
  return entries.filter(e => !e.startsWith('DNS:') || !allowed.has(e.slice(4).toLowerCase()));
};

// ---- What a device may send with a result ----------------------------------------------

const ERROR_CODE_RE = /^[a-z0-9_]{1,40}$/;
const CSR_RE = /^-----BEGIN CERTIFICATE REQUEST-----\n(?:[A-Za-z0-9+/=]{1,64}\n)+-----END CERTIFICATE REQUEST-----\n?$/;
const MAX_CSR = 16 * 1024;
const MAX_CHAIN = 64 * 1024;
const MAX_CHAIN_CERTS = 8;
const HEX64_RE = /^[0-9a-f]{64}$/;

/** What a key exchange job is called in the record, where a certificate job has another name. */
const KEX_EVENTS: Record<string, string> = { CERT_DEPLOYED: 'KEX_APPLIED', CERT_VERIFIED: 'KEX_VERIFIED' };
export const eventForKind = (kind: string, event: string): string => (kind === 'key_exchange' && KEX_EVENTS[event]) || event;

const GROUP_RE = /^[A-Za-z0-9-]{1,40}$/;

export interface ResultInput {
  step: JobStep; outcome: Outcome; keyExchangeGroup?: string;
  csrPem?: string; certificatePem?: string; fingerprintSha256?: string;
  errorCode?: string; message?: string; retryAfterSeconds?: number;
}

export interface IssuedCert { pem: string; fingerprintSha256: string; subject: string; subjectAltName: string; serial: string; notAfter: string; keyAlgorithm: string }

const cleanText = (v: unknown, max: number): string => String(v ?? '').replace(/[^\x20-\x7e]/g, ' ').slice(0, max).trim();

/** Reads a result body and refuses any field it does not know. */
export const parseResult = (body: unknown): ResultInput => {
  if (body === null || typeof body !== 'object' || Array.isArray(body)) return refuse('the result must be an object');
  const b = body as Record<string, unknown>;
  const allowed = ['step', 'outcome', 'csr_pem', 'certificate_pem', 'fingerprint_sha256', 'key_exchange_group', 'error_code', 'message', 'retry_after_seconds'];
  for (const k of Object.keys(b)) if (!allowed.includes(k)) refuse(`the result has an unknown field ${JSON.stringify(k)}`);
  const step = b.step as JobStep;
  const outcome = b.outcome as Outcome;
  if (typeof step !== 'string' || !['GENERATE_KEY_AND_CSR', 'ORDER', 'DEPLOY', 'VERIFY', 'CLEANUP'].includes(step)) refuse('the result names no known step');
  if (typeof outcome !== 'string' || !(OUTCOMES as readonly string[]).includes(outcome)) refuse('the result names no known outcome');
  const out: ResultInput = { step, outcome };
  if (b.csr_pem !== undefined) { if (typeof b.csr_pem !== 'string') refuse('csr_pem must be text'); out.csrPem = b.csr_pem as string; }
  if (b.certificate_pem !== undefined) { if (typeof b.certificate_pem !== 'string') refuse('certificate_pem must be text'); out.certificatePem = b.certificate_pem as string; }
  if (b.fingerprint_sha256 !== undefined) {
    if (typeof b.fingerprint_sha256 !== 'string' || !HEX64_RE.test(b.fingerprint_sha256)) refuse('fingerprint_sha256 must be 64 hex characters');
    out.fingerprintSha256 = b.fingerprint_sha256 as string;
  }
  if (b.key_exchange_group !== undefined) {
    if (typeof b.key_exchange_group !== 'string' || !GROUP_RE.test(b.key_exchange_group)) refuse('key_exchange_group must be the short name of a TLS group');
    out.keyExchangeGroup = b.key_exchange_group as string;
  }
  if (b.error_code !== undefined) {
    if (typeof b.error_code !== 'string' || !ERROR_CODE_RE.test(b.error_code)) refuse('error_code must be a short lowercase code');
    out.errorCode = b.error_code as string;
  }
  if (b.message !== undefined) out.message = cleanText(b.message, 300);
  if (b.retry_after_seconds !== undefined) {
    const n = b.retry_after_seconds;
    if (typeof n !== 'number' || !Number.isInteger(n) || n < 0 || n > 86400) refuse('retry_after_seconds must be a whole number of seconds, at most one day');
    out.retryAfterSeconds = n as number;
  }
  return out;
};

/** Checks the shape of a signing request. The runner checks its content against the grant. */
export const checkCsr = (pem: string | undefined): string => {
  if (!pem || pem.length > MAX_CSR || !CSR_RE.test(pem)) return refuse('a signing request in PEM form is required');
  return pem.endsWith('\n') ? pem : pem + '\n';
};

/** Reads an issued chain, leaf first. The helper checks it against its key and the grant. */
export const readIssuedChain = (pem: string | undefined, now: Date): IssuedCert => {
  if (!pem || pem.length > MAX_CHAIN) return refuse('the issued certificate chain in PEM form is required');
  const blocks = pem.match(/-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+?-----END CERTIFICATE-----/g) || [];
  if (!blocks.length || blocks.length > MAX_CHAIN_CERTS) return refuse(`the chain must hold 1 to ${MAX_CHAIN_CERTS} certificates`);
  if (pem.replace(/-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+?-----END CERTIFICATE-----/g, '').trim() !== '') return refuse('the chain holds something other than certificates');
  let leaf: crypto.X509Certificate;
  try {
    leaf = new crypto.X509Certificate(blocks[0] as string);
    for (const b of blocks.slice(1)) new crypto.X509Certificate(b);
  } catch { return refuse('the chain holds a certificate that cannot be read'); }
  if (leaf.ca) refuse('the first certificate in the chain is a CA certificate, not the issued one');
  const notAfter = new Date(leaf.validTo);
  if (!(notAfter.getTime() > now.getTime())) refuse('the issued certificate has already expired');
  return {
    pem: blocks.join('\n') + '\n',
    fingerprintSha256: crypto.createHash('sha256').update(leaf.raw).digest('hex'),
    subject: cleanText(leaf.subject.replace(/\n/g, ', '), 300),
    subjectAltName: leaf.subjectAltName || '',
    serial: leaf.serialNumber.toLowerCase(),
    notAfter: notAfter.toISOString(),
    keyAlgorithm: cleanText(leaf.publicKey.asymmetricKeyType || 'unknown', 30),
  };
};
