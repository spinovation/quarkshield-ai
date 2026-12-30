/**
 * CLM schedule rules: when a renewal starts on its own, and when the install step may
 * run. Nothing here touches the database.
 *
 * The rules come from the grant the approver signed:
 *
 *   renewal.fallback_lifetime_fraction_remaining   a renewal is due once this share of the
 *                                                  certificate's lifetime is all that is left
 *   renewal.use_ari                                when true, and the certificate authority
 *                                                  has said when to renew (ARI, RFC 9773),
 *                                                  its window is used in place of the share
 *   maintenance_windows                            the install step (DEPLOY) starts only inside
 *                                                  one of these; an empty list means any time
 *
 * The console adds nothing of its own. It cannot renew earlier than these rules say, or
 * install outside a window; the helper checks the window again against its own copy of
 * the grant. The certificate authority's window is passed on by a runner the grant names.
 */
import crypto from 'crypto';
import { ClmError } from './clmAuthority';

export interface Window { days: string[]; startUtc: string; endUtc: string }

const DAYS = ['SUN', 'MON', 'TUE', 'WED', 'THU', 'FRI', 'SAT'];   // as Date.getUTCDay() counts
const WEEK = 7 * 1440;
const MINUTE_MS = 60 * 1000;
const HOUR_MS = 60 * MINUTE_MS;

const clock = (hhmm: string) => Number(hhmm.slice(0, 2)) * 60 + Number(hhmm.slice(3, 5));
const minuteOfWeek = (t: Date) => t.getUTCDay() * 1440 + t.getUTCHours() * 60 + t.getUTCMinutes();

/** Each window as [start, length] in minutes of the week. A window whose end is not after its start runs past midnight. */
const spans = (windows: Window[]): [number, number][] => windows.flatMap(w => {
  const start = clock(w.startUtc);
  const length = (clock(w.endUtc) - start + 1440) % 1440;
  return w.days.map(d => [DAYS.indexOf(d) * 1440 + start, length] as [number, number]);
});

/** True when the install step may start now. A grant with no windows allows any time. */
export const windowOpen = (windows: Window[], now: Date): boolean => {
  if (!windows.length) return true;
  const t = minuteOfWeek(now);
  return spans(windows).some(([start, length]) => (t - start + WEEK) % WEEK < length);
};

/** When the install step may next start: now if a window is open, otherwise the start of the next one. */
export const nextWindowOpen = (windows: Window[], now: Date): Date => {
  if (windowOpen(windows, now)) return now;
  const t = minuteOfWeek(now);
  const wait = Math.min(...spans(windows).map(([start]) => (start - t + WEEK) % WEEK));
  return new Date(Math.floor(now.getTime() / MINUTE_MS) * MINUTE_MS + wait * MINUTE_MS);
};

/** The moment a renewal becomes due: when only `fraction` of the certificate's lifetime is left. */
export const renewalDueAt = (notBefore: Date, notAfter: Date, fraction: number): Date =>
  new Date(notAfter.getTime() - Math.max(0, notAfter.getTime() - notBefore.getTime()) * fraction);

/** What the certificate authority said about the installed certificate. */
export interface AriFacts { windowStart: Date; windowEnd: Date; checkedAt: Date; seed: string }

/** An answer older than this is not used: the runner has stopped asking, so the share of lifetime decides. */
export const ARI_FRESH_MS = 3 * 24 * HOUR_MS;
/** The certificate authority's window never puts a renewal later than this share of lifetime left. */
export const ARI_LATEST_FRACTION = 0.1;

/**
 * The moment inside the certificate authority's window at which this binding renews.
 * RFC 9773 asks for a random moment so that not every certificate renews at the start;
 * this one is spread the same way but is the same every time it is worked out.
 */
export const ariRenewAt = (seed: string, start: Date, end: Date): Date => {
  const h = crypto.createHash('sha256').update(`${seed}|${start.toISOString()}|${end.toISOString()}`).digest();
  return new Date(start.getTime() + Math.floor(Math.max(0, end.getTime() - start.getTime()) * (h.readUInt32BE(0) / 2 ** 32)));
};

/** When a renewal is due, and which rule said so. */
export const renewalTiming = (installed: { notBefore: Date; notAfter: Date }, fraction: number, ari: AriFacts | null | undefined, now: Date): { dueAt: Date; timedBy: 'ari' | 'lifetime' } => {
  if (ari && now.getTime() - ari.checkedAt.getTime() <= ARI_FRESH_MS && ari.windowEnd.getTime() > ari.windowStart.getTime()) {
    const latest = renewalDueAt(installed.notBefore, installed.notAfter, ARI_LATEST_FRACTION);
    const at = ariRenewAt(ari.seed, ari.windowStart, ari.windowEnd);
    return { dueAt: at.getTime() < latest.getTime() ? at : latest, timedBy: 'ari' };
  }
  return { dueAt: renewalDueAt(installed.notBefore, installed.notAfter, fraction), timedBy: 'lifetime' };
};

export interface EndedJob { state: string; closedAt: Date | null }

/** After a cancelled automatic start, nothing starts on its own for this long. */
export const CANCEL_HOLD_MS = 24 * HOUR_MS;
const FAIL_HOLD_BASE_MS = HOUR_MS;
const FAIL_HOLD_MAX_MS = 24 * HOUR_MS;

/**
 * How long to hold back after jobs that did not end well. `ended` holds the binding's
 * finished jobs, newest first. One failure waits an hour, and each further failure in a
 * row doubles the wait, up to a day. A cancelled job waits a day: the person who
 * cancelled meant it, and pausing the binding is how to stop for longer.
 */
export const holdUntil = (ended: EndedJob[]): { until: Date; why: string } | null => {
  const last = ended[0];
  if (!last || !last.closedAt || last.state === 'CLOSED') return null;
  if (last.state === 'CANCELLED') return { until: new Date(last.closedAt.getTime() + CANCEL_HOLD_MS), why: 'the last renewal was cancelled' };
  let failures = 0;
  for (const j of ended) { if (j.state === 'CLOSED') break; if (j.state !== 'CANCELLED') failures++; }
  const wait = Math.min(FAIL_HOLD_MAX_MS, FAIL_HOLD_BASE_MS * 2 ** Math.min(failures - 1, 10));
  return { until: new Date(last.closedAt.getTime() + wait), why: failures === 1 ? 'the last renewal did not succeed' : `the last ${failures} renewals did not succeed` };
};

export interface ScheduleFacts {
  /** 'key_exchange' for a binding whose grant sets a listener's key exchange. Absent means a certificate. */
  kind?: string;
  licensed: boolean;
  paused: boolean;
  managedBy: string;
  deviceActive: boolean;
  /** Why the newest grant cannot be used, or null when it can. 'none' text when there is no grant. */
  grantProblem: string | null;
  fraction: number;
  maxOrdersPerSevenDays: number;
  runnerActive: boolean;
  installed: { notBefore: Date; notAfter: Date } | null;
  /** Set only when the grant asks for renewal information and the answer is for the installed certificate. */
  ari?: AriFacts | null;
  activeJobId: string | null;
  /** Jobs started in the last seven days, not counting cancelled ones. */
  recentJobs: number;
  ended: EndedJob[];
}

export type ScheduleStatus = 'in_progress' | 'off' | 'scheduled' | 'held' | 'due';

export interface Schedule {
  status: ScheduleStatus;
  /** Plain words for the console. */
  reason: string;
  /** When the renewal is or was due. Null when that cannot be worked out. */
  dueAt: Date | null;
  /** For 'held': the earliest moment an automatic start is tried again, when known. */
  heldUntil: Date | null;
  /** Which rule gave dueAt: the certificate authority's window, or the share of lifetime left. */
  timedBy: 'ari' | 'lifetime' | null;
}

/**
 * Whether a renewal starts on its own now. 'due' is the only answer that starts one.
 * Starting still goes through the same checks as a renewal started by hand.
 */
export const decideSchedule = (f: ScheduleFacts, now: Date): Schedule => {
  const timing = f.installed && !f.grantProblem ? renewalTiming(f.installed, f.fraction, f.ari, now) : null;
  const dueAt = timing ? timing.dueAt : null;
  const byAri = timing?.timedBy === 'ari';
  const day = (d: Date) => d.toISOString().slice(0, 10);
  const say = (status: ScheduleStatus, reason: string, heldUntil: Date | null = null): Schedule => ({ status, reason, dueAt, heldUntil, timedBy: timing ? timing.timedBy : null });
  const kex = f.kind === 'key_exchange';
  if (f.activeJobId) return say('in_progress', `a ${kex ? 'key exchange change' : 'renewal'} is in progress (${f.activeJobId})`);
  if (!f.licensed) return say('off', 'the CLM license is not active');
  if (f.managedBy !== 'clm') return say('off', 'this binding is not managed by QuarkShield');
  if (f.paused) return say('off', 'the binding is paused');
  if (!f.deviceActive) return say('off', 'the helper device is revoked');
  if (f.grantProblem) return say('off', f.grantProblem);
  // A key exchange is changed when a person starts it. Nothing about it comes due.
  if (kex) return say('off', 'a key exchange change is started by hand; it has no schedule');
  if (!f.runnerActive) return say('off', 'none of the runners named in the grant is active');
  if (!f.installed) return say('off', 'the helper has not reported an installed certificate; start the first renewal by hand, or adopt the certificate in use');
  if (dueAt!.getTime() > now.getTime()) {
    return say('scheduled', byAri ? `the certificate authority suggests renewing between ${day(f.ari!.windowStart)} and ${day(f.ari!.windowEnd)}` : 'the certificate is not yet due for renewal');
  }
  if (f.recentJobs >= f.maxOrdersPerSevenDays) return say('held', `the grant allows ${f.maxOrdersPerSevenDays} renewals in 7 days, and ${f.recentJobs} were started`);
  const hold = holdUntil(f.ended);
  if (hold && hold.until.getTime() > now.getTime()) return say('held', hold.why, hold.until);
  return say('due', byAri ? 'the time the certificate authority suggested for renewal has come' : 'the certificate is due for renewal');
};

export interface InstalledCert { fingerprintSha256: string; notBefore: Date; notAfter: Date; serial: string; pem: string }

/** Reads the first certificate of a PEM text. Unlike an issued chain, an installed certificate may already have expired. */
export const readInstalledCert = (pem: unknown): InstalledCert => {
  if (typeof pem !== 'string' || pem.length > 64 * 1024) throw new ClmError('certificate_pem must hold the installed certificate in PEM form');
  const block = pem.match(/-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+?-----END CERTIFICATE-----/);
  if (!block) throw new ClmError('certificate_pem must hold the installed certificate in PEM form');
  let leaf: crypto.X509Certificate;
  try { leaf = new crypto.X509Certificate(block[0]); } catch { throw new ClmError('the installed certificate cannot be read'); }
  const notBefore = new Date(leaf.validFrom), notAfter = new Date(leaf.validTo);
  if (!Number.isFinite(notBefore.getTime()) || !Number.isFinite(notAfter.getTime()) || notAfter.getTime() <= notBefore.getTime()) {
    throw new ClmError('the installed certificate has no usable validity dates');
  }
  return { fingerprintSha256: crypto.createHash('sha256').update(leaf.raw).digest('hex'), notBefore, notAfter, serial: leaf.serialNumber.toLowerCase(), pem: leaf.toString() };
};
