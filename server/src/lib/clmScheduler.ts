/**
 * CLM scheduler: starts a renewal on its own once a certificate is due under the rule
 * its grant sets. The rules are in clmSchedule; this file reads the facts they need and
 * runs the check on a timer.
 *
 * A renewal the scheduler starts is the same job as one started by hand, and passes the
 * same checks. The scheduler only decides the moment.
 */
import pool from '../config/db';
import { ClmError, parseGrant } from './clmAuthority';
import { getClmLicense } from './clmLicense';
import { startJob } from './clmJobStore';
import { Schedule, ScheduleFacts, Window, decideSchedule, nextWindowOpen, windowOpen } from './clmSchedule';

export interface BindingSchedule extends Schedule {
  installed: { fingerprintSha256: string; serial: string | null; notBefore: Date; notAfter: Date; reportedAt: Date } | null;
  /** The grant's maintenance windows, and when the install step may next start. Null without a usable grant. */
  windows: Window[] | null;
  windowOpenNow: boolean | null;
  nextWindowOpensAt: Date | null;
  /** What the certificate authority said about the installed certificate, when the grant asks for it. */
  renewalInfo: { windowStart: Date; windowEnd: Date; checkedAt: Date; explanationUrl: string | null } | null;
}

const FACTS = `
  SELECT b.id, b.paused, b.managed_by, b.ari_fingerprint, b.ari_window_start, b.ari_window_end, b.ari_explanation_url, b.ari_checked_at, b.installed_fingerprint, b.installed_serial, b.installed_not_before, b.installed_not_after, b.installed_reported_at,
         d.status AS device_status, g.version, g.body, g.revoked_at, g.expires_at, k.status AS key_status,
         (SELECT j.id FROM clm_jobs j WHERE j.binding_id = b.id AND j.active LIMIT 1) AS active_job,
         (SELECT COUNT(*)::int FROM clm_jobs j WHERE j.binding_id = b.id AND j.created_at > $2::timestamptz - interval '7 days' AND j.state <> 'CANCELLED') AS recent,
         (SELECT COALESCE(json_agg(x), '[]'::json) FROM (
            SELECT j.state, j.closed_at FROM clm_jobs j WHERE j.binding_id = b.id AND NOT j.active ORDER BY j.closed_at DESC NULLS LAST, j.id LIMIT 12) x) AS ended,
         (g.runner_keys IS NOT NULL AND EXISTS (SELECT 1 FROM clm_devices r WHERE r.tenant_name = b.tenant_name AND r.role = 'runner' AND r.status = 'active'
            AND r.key_sha256 = ANY(g.runner_keys))) AS runner_active
    FROM clm_bindings b
    JOIN clm_devices d ON d.id = b.device_id
    LEFT JOIN LATERAL (SELECT * FROM clm_grants g WHERE g.binding_id = b.id ORDER BY g.version DESC LIMIT 1) g ON true
    LEFT JOIN clm_approver_keys k ON k.tenant_name = g.tenant_name AND k.key_id = g.approver_key_id
   WHERE b.tenant_name = $1
   ORDER BY b.created_at, b.id`;

/** The schedule of every binding of a tenant, by binding ID. */
export const bindingSchedules = async (tenant: string, now = new Date(), licensed?: boolean): Promise<Map<string, BindingSchedule>> => {
  const isLicensed = licensed ?? (await getClmLicense(tenant, now)).state === 'active';
  const r = await pool.query(FACTS, [tenant, now]);
  const out = new Map<string, BindingSchedule>();
  for (const row of r.rows) {
    let problem: string | null = null;
    let fraction = 0, maxOrders = 0, useAri = false;
    let windows: Window[] | null = null;
    let kind = 'certificate';
    if (row.version === null) problem = 'the binding has no grant yet';
    else if (row.revoked_at) problem = 'the grant was revoked';
    else if (new Date(row.expires_at).getTime() <= now.getTime()) problem = 'the grant has expired';
    else if (row.key_status !== 'active') problem = 'the approver key that signed the grant is no longer active';
    else {
      try {
        const g = parseGrant(Buffer.from(row.body, 'latin1'));
        useAri = g.renewal.useAri; fraction = g.renewal.fallbackFraction; maxOrders = g.renewal.maxOrdersPerSevenDays; windows = g.windows; kind = g.kind;
      } catch (e) {
        if (!(e instanceof ClmError)) throw e;
        problem = 'the stored grant cannot be read';
      }
    }
    const installed = row.installed_fingerprint && row.installed_not_before && row.installed_not_after
      ? { fingerprintSha256: row.installed_fingerprint as string, serial: row.installed_serial as string | null,
        notBefore: new Date(row.installed_not_before), notAfter: new Date(row.installed_not_after), reportedAt: new Date(row.installed_reported_at) }
      : null;
    // The authority's answer counts only for the certificate that is installed now.
    const renewalInfo = useAri && installed && row.ari_fingerprint === installed.fingerprintSha256 && row.ari_window_start && row.ari_window_end && row.ari_checked_at
      ? { windowStart: new Date(row.ari_window_start), windowEnd: new Date(row.ari_window_end), checkedAt: new Date(row.ari_checked_at), explanationUrl: (row.ari_explanation_url as string | null) || null }
      : null;
    const facts: ScheduleFacts = {
      ari: renewalInfo ? { windowStart: renewalInfo.windowStart, windowEnd: renewalInfo.windowEnd, checkedAt: renewalInfo.checkedAt, seed: row.id } : null,
      kind, licensed: isLicensed, paused: row.paused, managedBy: row.managed_by, deviceActive: row.device_status === 'active',
      grantProblem: problem, fraction, maxOrdersPerSevenDays: maxOrders, runnerActive: row.runner_active, installed,
      activeJobId: row.active_job, recentJobs: row.recent,
      ended: (row.ended as { state: string; closed_at: string | null }[]).map(e => ({ state: e.state, closedAt: e.closed_at ? new Date(e.closed_at) : null })),
    };
    out.set(row.id, {
      ...decideSchedule(facts, now), installed, windows, renewalInfo,
      windowOpenNow: windows ? windowOpen(windows, now) : null,
      nextWindowOpensAt: windows ? nextWindowOpen(windows, now) : null,
    });
  }
  return out;
};

export interface SchedulerRun { tenants: number; started: { tenant: string; bindingId: string; jobId: string }[]; notStarted: { tenant: string; bindingId: string; why: string }[] }

/** One pass over every tenant: starts a renewal for each binding that is due. */
export const runClmScheduler = async (now = new Date()): Promise<SchedulerRun> => {
  const run: SchedulerRun = { tenants: 0, started: [], notStarted: [] };
  const tenants = await pool.query(`SELECT DISTINCT tenant_name FROM clm_bindings ORDER BY tenant_name`);
  for (const { tenant_name: tenant } of tenants.rows) {
    if ((await getClmLicense(tenant, now)).state !== 'active') continue;
    run.tenants++;
    for (const [bindingId, s] of await bindingSchedules(tenant, now, true)) {
      if (s.status !== 'due') continue;
      // Each start is its own transaction and is checked again there, under a lock on the binding.
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        const started = await startJob(client as any, tenant, bindingId, { trigger: s.timedBy === 'ari' ? 'ari' : 'expiry', createdBy: 'scheduler', actor: 'system' }, now);
        if ('refusal' in started) {
          await client.query('ROLLBACK');
          run.notStarted.push({ tenant, bindingId, why: started.refusal[1] });
        } else {
          await client.query('COMMIT');
          run.started.push({ tenant, bindingId, jobId: started.job.id });
        }
      } catch (e: any) {
        await client.query('ROLLBACK').catch(() => undefined);
        run.notStarted.push({ tenant, bindingId, why: String(e?.message || e).slice(0, 200) });
      } finally {
        client.release();
      }
    }
  }
  return run;
};

// Five minutes unless CLM_SCHEDULER_SECONDS says otherwise (30 seconds to one hour).
const asked = Number(process.env.CLM_SCHEDULER_SECONDS);
const CHECK_EVERY_MS = (Number.isFinite(asked) && asked >= 30 && asked <= 3600 ? Math.floor(asked) : 300) * 1000;
const FIRST_CHECK_MS = Math.min(60 * 1000, CHECK_EVERY_MS);
let timer: NodeJS.Timeout | null = null;
let running = false;

/** Starts the regular check. Set CLM_SCHEDULER=off to leave renewals to be started by hand. */
export function startClmScheduler(): void {
  if (timer) return;
  if (String(process.env.CLM_SCHEDULER || '').toLowerCase() === 'off') {
    console.log('[clmScheduler] off (CLM_SCHEDULER=off): renewals start by hand only');
    return;
  }
  const tick = async () => {
    if (running) return;
    running = true;
    try {
      const run = await runClmScheduler();
      for (const s of run.started) console.log(`[clmScheduler] ${s.tenant} ${s.bindingId}: renewal ${s.jobId} started`);
      for (const n of run.notStarted) console.log(`[clmScheduler] ${n.tenant} ${n.bindingId}: not started (${n.why})`);
    } catch (e: any) {
      console.error('[clmScheduler] check failed:', e?.message || e);
    } finally {
      running = false;
    }
  };
  setTimeout(tick, FIRST_CHECK_MS).unref();
  timer = setInterval(tick, CHECK_EVERY_MS);
  timer.unref();
  console.log(`[clmScheduler] started (check every ${CHECK_EVERY_MS / 1000} seconds)`);
}
