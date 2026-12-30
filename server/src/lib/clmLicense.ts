/**
 * The CLM license: what a tenant has bought of certificate automation.
 *
 * It is separate from the endpoint license keys and from the plan add-ons. One row per
 * tenant says which plan it is on, how many bindings and devices it may have, and when
 * it ends. Platform staff grant and change it; a tenant can only read it.
 *
 * The license decides what the console will accept. It is not part of the trust model:
 * devices still check every grant and job against the approver key they pinned.
 */
import type { PoolClient } from 'pg';
import pool from '../config/db';

export const CLM_PLANS = ['pilot', 'production'] as const;
export type ClmPlan = typeof CLM_PLANS[number];

/** What a new license gets when the request leaves a value out. */
export const PLAN_DEFAULTS: Record<ClmPlan, { maxBindings: number; maxDevices: number; days: number }> = {
  pilot: { maxBindings: 5, maxDevices: 6, days: 90 },
  production: { maxBindings: 50, maxDevices: 20, days: 365 },
};

export const MAX_BINDINGS_CEILING = 100000;
export const MAX_DEVICES_CEILING = 10000;

/** `none`: never licensed. The others are a license row in that condition. */
export type ClmLicenseState = 'none' | 'active' | 'expired' | 'suspended' | 'revoked';

export interface ClmLicense {
  tenant: string;
  state: ClmLicenseState;
  plan: ClmPlan | null;
  maxBindings: number;
  maxDevices: number;
  startsAt: Date | null;
  expiresAt: Date | null;
  note: string;
  grantedBy: string | null;
  grantedAt: Date | null;
  updatedBy: string | null;
  updatedAt: Date | null;
}

export const NO_LICENSE = (tenant: string): ClmLicense => ({
  tenant, state: 'none', plan: null, maxBindings: 0, maxDevices: 0, startsAt: null, expiresAt: null,
  note: '', grantedBy: null, grantedAt: null, updatedBy: null, updatedAt: null,
});

/** The stored status and the dates give the state. An expired license is not stored as expired. */
export const licenseState = (row: { status: string; expires_at: Date | string | null } | null | undefined, now: Date): ClmLicenseState => {
  if (!row) return 'none';
  if (row.status === 'revoked') return 'revoked';
  if (row.status === 'suspended') return 'suspended';
  if (row.status !== 'active') return 'revoked';
  if (row.expires_at && new Date(row.expires_at).getTime() <= now.getTime()) return 'expired';
  return 'active';
};

export const licenseFromRow = (tenant: string, row: any, now: Date): ClmLicense => !row ? NO_LICENSE(tenant) : {
  tenant: row.tenant_name,
  state: licenseState(row, now),
  plan: row.plan,
  maxBindings: Number(row.max_bindings),
  maxDevices: Number(row.max_devices),
  startsAt: row.starts_at,
  expiresAt: row.expires_at,
  note: row.note || '',
  grantedBy: row.granted_by,
  grantedAt: row.granted_at,
  updatedBy: row.updated_by,
  updatedAt: row.updated_at,
};

type Db = Pick<PoolClient, 'query'>;

/** Tenant names in the CLM tables are lowercase. */
export const getClmLicense = async (tenant: string | null | undefined, now = new Date(), db: Db = pool): Promise<ClmLicense> => {
  const t = String(tenant || '').toLowerCase().trim();
  if (!t) return NO_LICENSE('');
  const r = await db.query(`SELECT * FROM clm_licenses WHERE tenant_name = $1`, [t]);
  return licenseFromRow(t, r.rows[0], now);
};

export class LicenseInputError extends Error {}

export interface LicenseInput { plan: ClmPlan; maxBindings: number; maxDevices: number; expiresAt: Date; note: string }

const wholeNumber = (v: unknown, name: string, ceiling: number): number => {
  if (typeof v !== 'number' || !Number.isInteger(v) || v < 1 || v > ceiling) {
    throw new LicenseInputError(`${name} must be a whole number from 1 to ${ceiling}.`);
  }
  return v;
};

const ALLOWED = new Set(['plan', 'maxBindings', 'maxDevices', 'expiresAt', 'note']);

/**
 * Reads a grant-or-change request. Values left out come from the license as it is now,
 * and otherwise from the plan's defaults. The end date is always required to be in the
 * future: a license with no end is not offered.
 */
export const parseLicenseInput = (body: unknown, current: ClmLicense | null, now: Date): LicenseInput => {
  if (!body || typeof body !== 'object' || Array.isArray(body)) throw new LicenseInputError('Send the license as a JSON object.');
  const b = body as Record<string, unknown>;
  for (const k of Object.keys(b)) if (!ALLOWED.has(k)) throw new LicenseInputError(`Unknown field "${k}".`);

  const has = current && current.state !== 'none' ? current : null;
  const plan = (b.plan ?? has?.plan) as ClmPlan;
  if (!CLM_PLANS.includes(plan)) throw new LicenseInputError('Choose a plan: pilot or production.');
  const samePlan = has?.plan === plan;
  const d = PLAN_DEFAULTS[plan];

  const maxBindings = wholeNumber(b.maxBindings ?? (samePlan ? has!.maxBindings : d.maxBindings), 'The number of bindings', MAX_BINDINGS_CEILING);
  const maxDevices = wholeNumber(b.maxDevices ?? (samePlan ? has!.maxDevices : d.maxDevices), 'The number of devices', MAX_DEVICES_CEILING);

  let expiresAt: Date;
  if (b.expiresAt === undefined || b.expiresAt === null || b.expiresAt === '') {
    const kept = samePlan && has!.expiresAt && has!.expiresAt.getTime() > now.getTime() ? has!.expiresAt : null;
    expiresAt = kept || new Date(now.getTime() + d.days * 24 * 3600 * 1000);
  } else {
    if (typeof b.expiresAt !== 'string') throw new LicenseInputError('Send the end date as text, for example 2027-06-30.');
    // A plain date means the end of that day, UTC.
    const text = /^\d{4}-\d{2}-\d{2}$/.test(b.expiresAt) ? `${b.expiresAt}T23:59:59Z` : b.expiresAt;
    expiresAt = new Date(text);
    if (Number.isNaN(expiresAt.getTime())) throw new LicenseInputError('The end date could not be read. Use a date such as 2027-06-30.');
    if (expiresAt.getTime() <= now.getTime()) throw new LicenseInputError('The end date must be in the future.');
    if (expiresAt.getTime() > now.getTime() + 5 * 366 * 24 * 3600 * 1000) throw new LicenseInputError('The end date can be at most five years from now.');
  }

  const note = b.note === undefined ? (has?.note || '') : b.note;
  if (typeof note !== 'string' || note.length > 500) throw new LicenseInputError('The note must be text of at most 500 characters.');
  return { plan, maxBindings, maxDevices, expiresAt, note: note.trim() };
};

/** How much of the license is in use. Revoked devices and used or expired codes do not count. */
export const clmUsage = async (tenant: string, db: Db = pool): Promise<{ bindings: number; devices: number; pendingCodes: number }> => {
  const r = await db.query(
    `SELECT
       (SELECT COUNT(*) FROM clm_bindings WHERE tenant_name = $1)::int AS bindings,
       (SELECT COUNT(*) FROM clm_devices WHERE tenant_name = $1 AND status = 'active')::int AS devices,
       (SELECT COUNT(*) FROM clm_enroll_codes WHERE tenant_name = $1 AND used_at IS NULL AND expires_at > now())::int AS pending_codes`,
    [tenant]);
  const x = r.rows[0] || {};
  return { bindings: x.bindings || 0, devices: x.devices || 0, pendingCodes: x.pending_codes || 0 };
};

/** True while a renewal that has started is still running. Such a job is allowed to finish. */
export const hasRunningJob = async (tenant: string, db: Db = pool): Promise<boolean> =>
  (await db.query(`SELECT 1 FROM clm_jobs WHERE tenant_name = $1 AND active AND state <> 'NEEDS_ATTENTION' LIMIT 1`, [tenant])).rows.length > 0;

const WORDS: Record<ClmLicenseState, string> = {
  none: 'Certificate automation is not licensed for this tenant.',
  active: '',
  expired: 'The certificate automation license for this tenant has ended.',
  suspended: 'The certificate automation license for this tenant is suspended.',
  revoked: 'The certificate automation license for this tenant was withdrawn.',
};
export const licenseProblem = (l: ClmLicense): string => WORDS[l.state];
