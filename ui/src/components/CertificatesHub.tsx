import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { AlertTriangle, ArrowRight, CheckCircle2, Circle, History, LayoutDashboard, RefreshCw, RotateCw } from 'lucide-react';
import CertAutomation from './CertAutomation';

/**
 * The Certificates tab: certificate lifecycle management (CLM) for one tenant.
 *
 * The tenant console shows this tab only when the tenant has a CLM license on record.
 * It has three pages: an overview (what needs someone, what renews when, how the
 * renewals are going), the automation screens, and the recent activity.
 *
 * The overview adds nothing of its own to the facts. Every status, date and reason on
 * it comes from the same server answers the automation screens use; it counts and
 * sorts them. The certificate inventory itself stays in the base product, under
 * Cryptographic BOM, and is linked from here.
 */

type Page = 'overview' | 'automation' | 'activity';
type AutomationSection = 'certs' | 'jobs' | 'devices' | 'keys';
type LicenseState = 'none' | 'active' | 'expired' | 'suspended' | 'revoked';

interface License { state: LicenseState; plan: string | null; maxBindings: number; maxDevices: number; expiresAt: string | null; usage?: { bindings: number; devices: number }; message: string }
interface Device { id: string; role: 'helper' | 'runner'; host: string; status: 'active' | 'revoked'; createdAt: string; lastSeenAt: string | null }
interface ApproverKey { keyId: string; status: 'active' | 'revoked' }
interface Renewal {
  status: 'scheduled' | 'due' | 'in_progress' | 'held' | 'off'; reason: string; dueAt: string | null; heldUntil: string | null;
  installed: { fingerprintSha256: string; notAfter: string } | null;
  windows: unknown[] | null; windowOpenNow: boolean | null; nextWindowOpensAt: string | null;
}
interface Binding {
  id: string; deviceId: string; host: string; deviceStatus: string; label: string; paused: boolean;
  grant: { expiresAt: string; names: string[]; kind?: string } | null; renewal: Renewal | null;
}
interface Job { id: string; bindingId: string; trigger: string; state: string; inProgress: boolean; errorMessage: string | null; createdAt: string; closedAt: string | null }
interface InventoryCert { fingerprint: string; isCa: boolean; inUse: boolean; keyAlgorithm: string | null; keyBits: number | null; a1Status: string; daysLeft: number | null }
interface Inventory { summary: { total: number; inUse: number }; truncated: boolean; certificates: InventoryCert[] }
interface ActivityItem { seq: number; eventType: string; jobId: string | null; actor: string; createdAt: string; details: Record<string, string | number> }
interface Data { license: License; bindings: Binding[]; jobs: Job[]; devices: Device[]; keys: ApproverKey[]; inventory: Inventory | null }

const INK = '#0f172a', TEXT = '#334155', MUTED = '#64748b', LINE = '#e2e8f0', ACCENT = '#0284c7';
const GREEN = '#15803d', AMBER = '#b45309', RED = '#b91c1c';
const DAY_MS = 86400000;
const QUIET_MS = DAY_MS;       // a device that has not called in for a day is listed
const SOON_DAYS = 30;
const HORIZON_DAYS = 90;

const panel: React.CSSProperties = { background: '#fff', border: `1px solid ${LINE}`, borderRadius: 10, padding: '1rem 1.1rem' };
const heading: React.CSSProperties = { fontSize: '0.92rem', fontWeight: 700, color: INK, margin: '0 0 0.6rem' };
const button: React.CSSProperties = { background: '#f1f5f9', border: `1px solid ${LINE}`, borderRadius: 6, color: INK, padding: '0.4rem 0.75rem', fontSize: '0.8rem', fontWeight: 600, cursor: 'pointer', display: 'inline-flex', alignItems: 'center', gap: 6, fontFamily: 'inherit' };
const link: React.CSSProperties = { background: 'none', border: 'none', padding: 0, color: ACCENT, fontWeight: 600, cursor: 'pointer', fontFamily: 'inherit', display: 'inline-flex', alignItems: 'center', gap: 4 };
const muted: React.CSSProperties = { color: MUTED };

const plural = (n: number, word: string) => `${n.toLocaleString()} ${word}${n === 1 ? '' : 's'}`;
const day = (iso: string | null | undefined) => (iso ? String(iso).slice(0, 10) : 'Unknown');
const when = (iso: string) => `${new Date(iso).toISOString().slice(0, 16).replace('T', ' ')} UTC`;
const sentence = (s: string) => (s ? s.charAt(0).toUpperCase() + s.slice(1) + (/[.!?]$/.test(s) ? '' : '.') : '');
const ago = (iso: string | null, now: number) => {
  if (!iso) return 'never';
  const m = Math.floor((now - new Date(iso).getTime()) / 60000);
  if (m < 1) return 'just now';
  if (m < 60) return `${plural(m, 'minute')} ago`;
  if (m < 1440) return `${plural(Math.floor(m / 60), 'hour')} ago`;
  return `${plural(Math.floor(m / 1440), 'day')} ago`;
};
const hex = (s: string) => s.toLowerCase().replace(/[^0-9a-f]/g, '');

const STAGES: [string, string][] = [
  ['SCHEDULED', 'Waiting to start'], ['KEY_READY', 'Key created'], ['ORDERED', 'Ordered'],
  ['ISSUED', 'Issued'], ['DEPLOYED', 'Installed'], ['VERIFIED', 'Verified'],
];

const EVENT: Record<string, string> = {
  BINDING_CREATED: 'Certificate added to automation', BINDING_PAUSED: 'Certificate paused', BINDING_RESUMED: 'Certificate resumed', GRANT_ACCEPTED: 'Signed grant accepted',
  ENROLL_CODE_CREATED: 'Enrollment code created', DEVICE_ENROLLED: 'Device enrolled', DEVICE_REVOKED: 'Device revoked',
  APPROVER_KEY_REGISTERED: 'Approver key registered', APPROVER_KEY_REVOKED: 'Approver key revoked',
  REVOCATION_ORDERED: 'Revocation order accepted', REVOCATION_LEASED: 'Revocation handed to the runner', REVOCATION_REQUESTED: 'Revocation accepted by the certificate authority',
  REVOCATION_CONFIRMED: 'Revocation confirmed in the published list', REVOCATION_NOT_PUBLISHED: 'Revocation cannot be confirmed: no list is named',
  REVOCATION_UNCONFIRMED: 'Revocation not confirmed in time', REVOCATION_CHECK_ENDED: 'Certificate expired before the revocation was confirmed',
  REVOCATION_RETRY: 'Revocation will be tried again', REVOCATION_FAILED: 'Revocation failed', REVOCATION_REFUSED: 'Runner refused a revocation order',
  REVOCATION_CANCELLED: 'Revocation order withdrawn',
  EMERGENCY_ORDERED: 'Emergency rotation order accepted',
  KEX_APPLIED: 'Key exchange setting written', KEX_VERIFIED: 'Hybrid key exchange verified',
  JOB_SCHEDULED: 'Renewal started', JOB_LEASED: 'Step handed to a device', JOB_CANCELLED: 'Renewal cancelled',
  KEY_GENERATED: 'New key created on the web server', CERT_ORDERED: 'Certificate ordered', CERT_ISSUED: 'Certificate issued',
  CERT_DEPLOYED: 'Certificate installed', CERT_VERIFIED: 'Installed certificate verified', CERT_REPORTED: 'Installed certificate reported',
  CERT_REJECTED: 'Certificate refused', JOB_CLOSED: 'Renewal finished', JOB_FAILED: 'Renewal failed', JOB_RETRY: 'Renewal will be tried again',
  JOB_NEEDS_ATTENTION: 'Renewal needs attention', JOB_ROLLED_BACK: 'Rolled back to the previous certificate',
  JOB_REFUSED_BY_DEVICE: 'Device refused a step', RENEWAL_INFO_REPORTED: 'Renewal window received from the certificate authority',
  LICENSE_GRANTED: 'License granted', LICENSE_CHANGED: 'License changed', LICENSE_SUSPENDED: 'License suspended',
  LICENSE_RESUMED: 'License resumed', LICENSE_REVOKED: 'License withdrawn', CLM_LICENSE_LIMIT: 'License limit reached',
};
const BAD_EVENTS = new Set(['REVOCATION_FAILED', 'REVOCATION_REFUSED', 'REVOCATION_UNCONFIRMED', 'JOB_FAILED', 'JOB_NEEDS_ATTENTION', 'JOB_ROLLED_BACK', 'CERT_REJECTED', 'JOB_REFUSED_BY_DEVICE', 'LICENSE_SUSPENDED', 'LICENSE_REVOKED', 'CLM_LICENSE_LIMIT']);
// The same job events, said for a key exchange change.
const KEX_EVENT: Record<string, string> = {
  JOB_SCHEDULED: 'Key exchange change started', JOB_CANCELLED: 'Key exchange change cancelled', JOB_CLOSED: 'Key exchange change finished',
  JOB_RETRY: 'Key exchange change will be tried again', JOB_NEEDS_ATTENTION: 'Key exchange change needs attention',
  JOB_ROLLED_BACK: 'Rolled back to the previous key exchange setting', JOB_FAILED: 'Key exchange change failed',
};
const eventLabel = (t: string, kind?: unknown) => (kind === 'key_exchange' && KEX_EVENT[t]) || EVENT[t] || sentence(t.toLowerCase().replace(/_/g, ' ')).replace(/\.$/, '');
const actorText = (a: string) => a.replace(/^user:/, '').replace(/^device:/, 'device ').replace(/^platform:/, 'QuarkShield staff, ').replace(/^system:?/, 'QuarkShield ');

/** When the next maintenance window opens, for a certificate that has windows and is outside one now. */
const nextWindow = (r: Renewal | null): string | null => (r && r.windows && r.windows.length && !r.windowOpenNow ? r.nextWindowOpensAt : null);

interface Attention { level: 'bad' | 'warn'; title: string; detail: string; go?: { section: AutomationSection; open?: string } }

/** Everything on the overview that asks for a person, worst first. Counts and sorts what the server already said. */
const attentionFor = (d: Data, now: number): Attention[] => {
  const out: Attention[] = [];
  const active = d.devices.filter(x => x.status === 'active');
  const managedPrints = new Set(d.bindings.map(b => b.renewal?.installed?.fingerprintSha256).filter(Boolean).map(f => hex(f as string)));

  for (const b of d.bindings) {
    const go = { section: 'certs' as const, open: b.id };
    const job = d.jobs.find(j => j.bindingId === b.id);   // jobs arrive newest first
    const installed = b.renewal?.installed;
    const left = installed ? Math.floor((new Date(installed.notAfter).getTime() - now) / DAY_MS) : null;

    const kex = b.grant?.kind === 'key_exchange';
    if (kex && job?.state === 'NEEDS_ATTENTION') out.push({ level: 'bad', title: `${b.label}: the key exchange change needs attention`, detail: sentence(job.errorMessage || 'A step could not be finished and will not be retried by itself'), go: { section: 'jobs' } });
    else if (kex && job?.state === 'ROLLED_BACK') out.push({ level: 'warn', title: `${b.label}: the key exchange change was not kept`, detail: sentence(job.errorMessage || 'The previous setting is in place again'), go: { section: 'jobs' } });
    else if (kex && job?.state === 'RETRY_WAIT') out.push({ level: 'warn', title: `${b.label}: the key exchange change is waiting`, detail: sentence(job.errorMessage || 'The last try did not finish'), go: { section: 'jobs' } });
    else if (kex) { /* nothing to say about its last change */ }
    else if (job?.state === 'NEEDS_ATTENTION') out.push({ level: 'bad', title: `${b.label}: the renewal needs attention`, detail: sentence(job.errorMessage || 'A step could not be finished and will not be retried by itself'), go: { section: 'jobs' } });
    else if (job?.state === 'FAILED') out.push({ level: 'bad', title: `${b.label}: the last renewal failed`, detail: sentence(job.errorMessage || 'No reason was recorded'), go: { section: 'jobs' } });
    else if (job?.state === 'ROLLED_BACK') out.push({ level: 'warn', title: `${b.label}: the new certificate was rolled back`, detail: sentence(job.errorMessage || 'The previous certificate is in place again'), go: { section: 'jobs' } });
    else if (job?.state === 'RETRY_WAIT') out.push({ level: 'warn', title: `${b.label}: the renewal is waiting to retry`, detail: sentence(job.errorMessage || 'The last try did not finish'), go: { section: 'jobs' } });

    if (left !== null && left < 0) out.push({ level: 'bad', title: `${b.label}: the installed certificate has expired`, detail: `It ended ${day(installed!.notAfter)}.`, go });
    else if (left !== null && left <= 7) out.push({ level: 'bad', title: `${b.label}: the certificate ends in ${plural(left, 'day')}`, detail: b.renewal ? sentence(b.renewal.reason) : `It ends ${day(installed!.notAfter)}.`, go });

    if (b.deviceStatus !== 'active') out.push({ level: 'bad', title: `${b.label}: its web server is no longer enrolled`, detail: `The helper on ${b.host} was revoked, so nothing can be installed there.`, go });
    if (!b.grant) out.push({ level: 'warn', title: `${b.label}: waiting for a signed grant`, detail: 'Nothing happens for this certificate until your approver signs a grant and it is uploaded.', go });
    else {
      const g = new Date(b.grant.expiresAt).getTime();
      if (g < now) out.push({ level: 'bad', title: `${b.label}: the grant has run out`, detail: `It ended ${day(b.grant.expiresAt)}. ${kex ? 'No change can start' : 'Renewals stop'} until your approver signs a new one.`, go });
      else if (g - now < SOON_DAYS * DAY_MS) out.push({ level: 'warn', title: `${b.label}: the grant runs out ${day(b.grant.expiresAt)}`, detail: 'Ask your approver for a new grant before then.', go });
    }
    if (b.renewal?.status === 'held') out.push({ level: 'warn', title: `${b.label}: automatic renewal is on hold`, detail: sentence(b.renewal.reason) + (b.renewal.heldUntil ? ` The next automatic try is after ${when(b.renewal.heldUntil)}.` : ''), go });
    if (installed && nextWindow(b.renewal) && new Date(nextWindow(b.renewal)!).getTime() > new Date(installed.notAfter).getTime()) {
      out.push({ level: 'bad', title: `${b.label}: the next maintenance window is after the certificate ends`, detail: `The window opens ${when(nextWindow(b.renewal)!)}; the certificate ends ${day(installed.notAfter)}.`, go });
    }
  }

  for (const x of active) {
    const seen = x.lastSeenAt ? new Date(x.lastSeenAt).getTime() : 0;
    if (now - seen > QUIET_MS) out.push({ level: 'warn', title: `${x.host}: no contact from the ${x.role}`, detail: `Last contact ${ago(x.lastSeenAt, now)}. Check that the service is running there.`, go: { section: 'devices' } });
  }
  if (d.bindings.length > 0 && !active.some(x => x.role === 'runner')) {
    out.push({ level: 'bad', title: 'No runner is enrolled', detail: 'A runner orders certificates from the certificate authority. Without one, no renewal can get past its first step.', go: { section: 'devices' } });
  }

  if (d.inventory) {
    const unmanaged = d.inventory.certificates.filter(c => c.inUse && !c.isCa && c.daysLeft !== null && c.daysLeft <= SOON_DAYS && !managedPrints.has(hex(c.fingerprint)));
    if (unmanaged.length) out.push({ level: 'warn', title: `${plural(unmanaged.length, 'certificate')} found by the scanner ${unmanaged.length === 1 ? 'ends' : 'end'} within ${SOON_DAYS} days and ${unmanaged.length === 1 ? 'is' : 'are'} not under automation`, detail: 'They are listed in the certificate inventory.' });
  }
  return out.sort((a, b) => (a.level === b.level ? 0 : a.level === 'bad' ? -1 : 1));
};

const Tile: React.FC<{ label: string; value: string; note?: string; color?: string }> = ({ label, value, note, color = INK }) => (
  <div style={{ ...panel, padding: '0.8rem 0.95rem' }}>
    <div style={{ fontSize: '0.74rem', fontWeight: 600, color: MUTED }}>{label}</div>
    <div style={{ fontSize: '1.55rem', fontWeight: 800, color, lineHeight: 1.2 }}>{value}</div>
    {note && <div style={{ fontSize: '0.74rem', color: MUTED }}>{note}</div>}
  </div>
);

const Overview: React.FC<{ tenant: string; onAutomation: (section: AutomationSection, open?: string) => void; onInventory?: () => void }> = ({ tenant, onAutomation, onInventory }) => {
  const [data, setData] = useState<Data | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [now, setNow] = useState(() => Date.now());
  const alive = useRef(true);
  useEffect(() => { alive.current = true; return () => { alive.current = false; }; }, []);

  const load = useCallback(async (quiet = false) => {
    if (!quiet) setLoading(true);
    const get = async (path: string) => {
      const res = await fetch(`${path}?tenant=${encodeURIComponent(tenant)}`, { credentials: 'include' });
      const json = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(json.error || `The server answered ${res.status}.`);
      return json;
    };
    try {
      const [license, b, j, dv, k] = await Promise.all([get('/api/clm/license'), get('/api/clm/bindings'), get('/api/clm/jobs'), get('/api/clm/devices'), get('/api/clm/approver-keys')]);
      // The inventory belongs to the base product. If it cannot be read, the rest still shows.
      const inventory: Inventory | null = await get('/api/pki/inventory').catch(() => null);
      if (alive.current) { setData({ license, bindings: b.bindings, jobs: j.jobs, devices: dv.devices, keys: k.keys, inventory }); setNow(Date.now()); setError(null); }
    } catch (err: any) {
      if (alive.current) setError(err.message || 'Could not load the overview.');
    }
    if (alive.current) setLoading(false);
  }, [tenant]);
  useEffect(() => { setData(null); load(); }, [load]);

  const running = !!data?.jobs.some(j => j.inProgress);
  useEffect(() => {
    if (!running) return;
    const t = setInterval(() => { if (!document.hidden) load(true); }, 30000);
    return () => clearInterval(t);
  }, [running, load]);

  const attention = useMemo(() => (data ? attentionFor(data, now) : []), [data, now]);

  if (loading && !data) return <div role="status" style={{ ...muted, padding: '1.5rem', textAlign: 'center' }}><RefreshCw size={16} className="spin" style={{ verticalAlign: '-3px', marginRight: 8 }} />Loading the overview…</div>;
  if (error && !data) return (
    <div role="alert" style={{ ...panel, borderColor: '#fecaca', background: '#fef2f2', color: RED, display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '1rem', flexWrap: 'wrap' }}>
      {error}<button style={button} onClick={() => load()}><RefreshCw size={13} /> Try again</button>
    </div>
  );
  if (!data) return null;

  const { license, bindings, jobs, devices, keys, inventory } = data;
  const activeDevices = devices.filter(d => d.status === 'active');
  const hasKey = keys.some(k => k.status === 'active');
  const hasHelper = activeDevices.some(d => d.role === 'helper'), hasRunner = activeDevices.some(d => d.role === 'runner');
  const hasGrant = bindings.some(b => b.grant);
  const steps: [boolean, string, string, AutomationSection][] = [
    [hasKey, 'Register an approver key', 'Your approver creates a key that QuarkShield never holds, and its public half is registered here.', 'keys'],
    [hasHelper && hasRunner, 'Enroll a helper and a runner', 'The helper is the web server that holds the certificate. The runner talks to the certificate authority.', 'devices'],
    [bindings.length > 0, 'Add a certificate', 'Name the certificate and the web server it lives on.', 'certs'],
    [hasGrant, 'Upload a signed grant', 'Your approver signs the rules for that certificate. Renewals start once the grant is uploaded.', 'certs'],
  ];
  const setupDone = steps.every(s => s[0]);

  const underAutomation = bindings.filter(b => b.grant && !b.paused && b.renewal?.status !== 'off').length;
  const ends = bindings.map(b => b.renewal?.installed).filter(Boolean).map(i => Math.floor((new Date(i!.notAfter).getTime() - now) / DAY_MS));
  const within = (n: number) => ends.filter(e => e >= 0 && e <= n).length;
  const dueNow = bindings.filter(b => b.renewal?.status === 'due' || b.renewal?.status === 'in_progress').length;
  const quiet = activeDevices.filter(d => now - (d.lastSeenAt ? new Date(d.lastSeenAt).getTime() : 0) > QUIET_MS).length;
  const bad = attention.filter(a => a.level === 'bad').length;

  const inFlight = jobs.filter(j => j.inProgress);
  const recent = jobs.filter(j => j.closedAt && now - new Date(j.closedAt).getTime() < 30 * DAY_MS);
  const closed = (s: string) => recent.filter(j => j.state === s).length;

  const timeline = bindings.filter(b => b.renewal?.installed).sort((a, b) => new Date(a.renewal!.installed!.notAfter).getTime() - new Date(b.renewal!.installed!.notAfter).getTime());
  const pos = (iso: string) => Math.max(0, Math.min(100, ((new Date(iso).getTime() - now) / (HORIZON_DAYS * DAY_MS)) * 100));
  const inHorizon = (iso: string) => new Date(iso).getTime() - now <= HORIZON_DAYS * DAY_MS;

  const leaves = (inventory?.certificates || []).filter(c => c.inUse && !c.isCa);
  const byKey = new Map<string, number>();
  for (const c of leaves) { const k = c.keyAlgorithm ? `${c.keyAlgorithm}${c.keyBits ? ` ${c.keyBits}` : ''}` : 'Unknown key'; byKey.set(k, (byKey.get(k) || 0) + 1); }
  const keyRows = [...byKey.entries()].sort((a, b) => b[1] - a[1]).slice(0, 6);
  const pq = leaves.filter(c => c.a1Status === 'pq_approved').length;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.9rem', color: TEXT, fontSize: '0.85rem', lineHeight: 1.55 }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.75rem', flexWrap: 'wrap' }}>
        <div style={muted}>
          {license.plan ? `${license.plan.charAt(0).toUpperCase()}${license.plan.slice(1)} license` : 'License'}
          {license.usage && ` · ${license.usage.bindings} of ${plural(license.maxBindings, 'certificate')} · ${license.usage.devices} of ${plural(license.maxDevices, 'device')}`}
          {license.expiresAt && ` · ${new Date(license.expiresAt).getTime() > now ? 'ends' : 'ended'} ${day(license.expiresAt)}`}
        </div>
        <button style={button} onClick={() => load()} disabled={loading}><RefreshCw size={13} className={loading ? 'spin' : undefined} /> Refresh</button>
      </div>

      {license.state !== 'active' && <div role="status" style={{ ...panel, borderColor: '#fed7aa', background: '#fff7ed', color: '#9a3412' }}>{license.message} Everything here can still be read. Nothing new can be added or started.</div>}
      {error && <div role="alert" style={{ ...panel, borderColor: '#fecaca', background: '#fef2f2', color: RED }}>Could not refresh: {error}</div>}

      {!setupDone && (
        <section style={panel} aria-label="Getting started">
          <h3 style={heading}>Getting started</h3>
          <ol style={{ listStyle: 'none', margin: 0, padding: 0, display: 'flex', flexDirection: 'column', gap: '0.55rem' }}>
            {steps.map(([done, title, text, section], i) => (
              <li key={title} style={{ display: 'flex', gap: '0.6rem', alignItems: 'flex-start' }}>
                {done ? <CheckCircle2 size={18} color={GREEN} aria-label="Done" style={{ flex: '0 0 auto', marginTop: 2 }} /> : <Circle size={18} color="#94a3b8" aria-label="Not done yet" style={{ flex: '0 0 auto', marginTop: 2 }} />}
                <span style={{ flex: 1, minWidth: 0 }}>
                  <span style={{ fontWeight: 700, color: INK }}>{i + 1}. {title}</span>
                  <span style={{ display: 'block', ...muted }}>{text}</span>
                </span>
                {!done && <button style={link} onClick={() => onAutomation(section)}>Open <ArrowRight size={13} /></button>}
              </li>
            ))}
          </ol>
        </section>
      )}

      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(170px, 1fr))', gap: '0.7rem' }}>
        <Tile label="Under automation" value={String(underAutomation)} note={leaves.length >= bindings.length && leaves.length > 0 ? `of ${plural(leaves.length, 'certificate')} the scanner found in use` : `of ${plural(bindings.length, 'certificate')} added`} />
        <Tile label={`Ending within ${SOON_DAYS} days`} value={String(within(SOON_DAYS))} note={`${within(7)} within 7 days · ${within(HORIZON_DAYS)} within ${HORIZON_DAYS}`} color={within(7) ? RED : within(SOON_DAYS) ? AMBER : INK} />
        <Tile label="Renewals due or running" value={String(dueNow)} note={`${plural(inFlight.length, 'renewal')} in progress`} />
        <Tile label="Needs attention" value={String(attention.length)} note={attention.length ? `${bad} serious` : 'Nothing right now'} color={bad ? RED : attention.length ? AMBER : GREEN} />
        <Tile label="Devices" value={String(activeDevices.length)} note={quiet ? `${quiet} not heard from in a day` : 'All in contact'} color={quiet ? AMBER : INK} />
      </div>

      <section style={panel} aria-label="Needs attention">
        <h3 style={heading}>Needs attention</h3>
        {attention.length === 0 ? (
          <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center', color: GREEN }}><CheckCircle2 size={16} /> Nothing needs you right now.</div>
        ) : (
          <ul style={{ listStyle: 'none', margin: 0, padding: 0 }}>
            {attention.map((a, i) => (
              <li key={i} style={{ display: 'flex', gap: '0.6rem', alignItems: 'flex-start', padding: '0.5rem 0', borderTop: i ? `1px solid ${LINE}` : 'none' }}>
                <AlertTriangle size={16} color={a.level === 'bad' ? RED : AMBER} aria-label={a.level === 'bad' ? 'Serious' : 'Warning'} style={{ flex: '0 0 auto', marginTop: 3 }} />
                <span style={{ flex: 1, minWidth: 0, overflowWrap: 'anywhere' }}>
                  <span style={{ fontWeight: 700, color: INK }}>{a.title}</span>
                  <span style={{ display: 'block', ...muted }}>{a.detail}</span>
                </span>
                {a.go ? <button style={link} onClick={() => onAutomation(a.go!.section, a.go!.open)}>Open <ArrowRight size={13} /></button>
                  : onInventory && <button style={link} onClick={onInventory}>Inventory <ArrowRight size={13} /></button>}
              </li>
            ))}
          </ul>
        )}
      </section>

      <section style={panel} aria-label="Renewal timeline">
        <h3 style={heading}>Next {HORIZON_DAYS} days</h3>
        {timeline.length === 0 ? <div style={muted}>No installed certificate has been reported yet. A certificate appears here after its helper reports what is installed.</div> : (
          <>
            <div style={{ display: 'flex', gap: '1rem', flexWrap: 'wrap', fontSize: '0.74rem', ...muted, marginBottom: '0.5rem' }}>
              <span><span style={{ display: 'inline-block', width: 10, height: 10, borderRadius: 5, background: ACCENT, marginRight: 5 }} />Renewal due</span>
              <span><span style={{ display: 'inline-block', width: 3, height: 11, background: '#94a3b8', marginRight: 5, verticalAlign: '-1px' }} />Next maintenance window</span>
              <span><span style={{ display: 'inline-block', width: 3, height: 11, background: RED, marginRight: 5, verticalAlign: '-1px' }} />Certificate ends</span>
            </div>
            {timeline.map(b => {
              const r = b.renewal!, inst = r.installed!, win = nextWindow(r);
              return (
                <div key={b.id} style={{ display: 'grid', gridTemplateColumns: 'minmax(120px, 220px) 1fr', gap: '0.8rem', alignItems: 'center', padding: '0.35rem 0', borderTop: `1px solid ${LINE}` }}>
                  <button style={{ ...link, color: INK, textAlign: 'left', overflowWrap: 'anywhere' }} onClick={() => onAutomation('certs', b.id)}>{b.label}</button>
                  <div>
                    <div style={{ position: 'relative', height: 14, background: '#f1f5f9', borderRadius: 7 }} aria-hidden="true">
                      {win && inHorizon(win) && <span style={{ position: 'absolute', left: `${pos(win)}%`, top: 1, width: 3, height: 12, background: '#94a3b8' }} />}
                      {inHorizon(inst.notAfter) && <span style={{ position: 'absolute', left: `${pos(inst.notAfter)}%`, top: 0, width: 3, height: 14, background: RED }} />}
                      {r.dueAt && inHorizon(r.dueAt) && <span style={{ position: 'absolute', left: `calc(${pos(r.dueAt)}% - 5px)`, top: 2, width: 10, height: 10, borderRadius: 5, background: ACCENT }} />}
                    </div>
                    <div style={{ fontSize: '0.74rem', ...muted }}>
                      {r.dueAt ? `Renewal ${new Date(r.dueAt).getTime() <= now ? 'was due' : 'due'} ${day(r.dueAt)}` : 'No renewal date'}
                      {win ? ` · window opens ${when(win)}` : r.windows && r.windows.length ? ' · window open now' : ''}
                      {` · ends ${day(inst.notAfter)}`}
                    </div>
                  </div>
                </div>
              );
            })}
            <div style={{ display: 'grid', gridTemplateColumns: 'minmax(120px, 220px) 1fr', gap: '0.8rem', fontSize: '0.7rem', ...muted }}>
              <span />
              <span style={{ display: 'flex', justifyContent: 'space-between' }}><span>Today</span><span>30 days</span><span>60 days</span><span>{HORIZON_DAYS} days</span></span>
            </div>
          </>
        )}
      </section>

      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(300px, 1fr))', gap: '0.9rem' }}>
        <section style={panel} aria-label="Renewals in progress">
          <h3 style={heading}>Renewals in progress</h3>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: '0.4rem' }}>
            {STAGES.map(([state, label]) => {
              const n = inFlight.filter(j => j.state === state).length;
              return (
                <div key={state} style={{ border: `1px solid ${n ? '#bae6fd' : LINE}`, background: n ? '#f0f9ff' : '#fff', borderRadius: 8, padding: '0.45rem 0.6rem' }}>
                  <div style={{ fontSize: '1.1rem', fontWeight: 800, color: n ? ACCENT : '#94a3b8' }}>{n}</div>
                  <div style={{ fontSize: '0.72rem', ...muted }}>{label}</div>
                </div>
              );
            })}
          </div>
          <div style={{ marginTop: '0.6rem', ...muted }}>
            Last 30 days: {closed('CLOSED')} finished, {closed('FAILED')} failed, {closed('ROLLED_BACK')} rolled back, {closed('CANCELLED')} cancelled.{' '}
            <button style={link} onClick={() => onAutomation('jobs')}>All renewals <ArrowRight size={13} /></button>
          </div>
        </section>

        <section style={panel} aria-label="Key types">
          <h3 style={heading}>Key types of certificates in use</h3>
          {!inventory ? <div style={muted}>The certificate inventory could not be read.</div> : leaves.length === 0 ? <div style={muted}>The scanner has not found a certificate in use yet.</div> : (
            <>
              {keyRows.map(([k, n]) => (
                <div key={k} style={{ display: 'grid', gridTemplateColumns: '110px 1fr 40px', gap: '0.6rem', alignItems: 'center', marginBottom: '0.3rem' }}>
                  <span style={{ color: INK, overflowWrap: 'anywhere' }}>{k}</span>
                  <span style={{ height: 10, background: '#f1f5f9', borderRadius: 5 }} aria-hidden="true"><span style={{ display: 'block', height: 10, width: `${(n / leaves.length) * 100}%`, background: ACCENT, borderRadius: 5 }} /></span>
                  <span style={{ textAlign: 'right', fontWeight: 700, color: INK }}>{n}</span>
                </div>
              ))}
              <div style={{ marginTop: '0.5rem', ...muted }}>
                {pq} of {plural(leaves.length, 'certificate')} {pq === 1 ? 'uses' : 'use'} a post-quantum signature key.
                {inventory.truncated && ' The inventory is longer than what is counted here.'}{' '}
                {onInventory && <button style={link} onClick={onInventory}>Certificate inventory <ArrowRight size={13} /></button>}
              </div>
            </>
          )}
        </section>
      </div>

      <section style={panel} aria-label="Devices">
        <h3 style={heading}>Devices</h3>
        {activeDevices.length === 0 ? <div style={muted}>No device is enrolled. <button style={link} onClick={() => onAutomation('devices')}>Enroll one <ArrowRight size={13} /></button></div> : (
          <div style={{ overflowX: 'auto' }}>
            <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '0.82rem' }}>
              <thead><tr style={{ textAlign: 'left', color: MUTED }}><th style={{ padding: '0.3rem 0.5rem 0.3rem 0', fontWeight: 600 }}>Host</th><th style={{ padding: '0.3rem 0.5rem', fontWeight: 600 }}>Role</th><th style={{ padding: '0.3rem 0', fontWeight: 600 }}>Last contact</th></tr></thead>
              <tbody>
                {activeDevices.map(d => {
                  const isQuiet = now - (d.lastSeenAt ? new Date(d.lastSeenAt).getTime() : 0) > QUIET_MS;
                  return (
                    <tr key={d.id} style={{ borderTop: `1px solid ${LINE}` }}>
                      <td style={{ padding: '0.35rem 0.5rem 0.35rem 0', color: INK, overflowWrap: 'anywhere' }}>{d.host}</td>
                      <td style={{ padding: '0.35rem 0.5rem' }}>{d.role === 'helper' ? 'Helper (web server)' : 'Runner'}</td>
                      <td style={{ padding: '0.35rem 0', color: isQuiet ? AMBER : TEXT, fontWeight: isQuiet ? 700 : 400 }}>{ago(d.lastSeenAt, now)}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
};

const Activity: React.FC<{ tenant: string }> = ({ tenant }) => {
  const [events, setEvents] = useState<ActivityItem[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const alive = useRef(true);
  useEffect(() => { alive.current = true; return () => { alive.current = false; }; }, []);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const res = await fetch(`/api/clm/activity?tenant=${encodeURIComponent(tenant)}`, { credentials: 'include' });
      const json = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(json.error || `The server answered ${res.status}.`);
      if (alive.current) { setEvents(json.events); setError(null); }
    } catch (err: any) {
      if (alive.current) setError(err.message || 'Could not load the activity.');
    }
    if (alive.current) setLoading(false);
  }, [tenant]);
  useEffect(() => { setEvents(null); load(); }, [load]);

  if (loading && !events) return <div role="status" style={{ ...muted, padding: '1.5rem', textAlign: 'center' }}><RefreshCw size={16} className="spin" style={{ verticalAlign: '-3px', marginRight: 8 }} />Loading the activity…</div>;
  if (error && !events) return (
    <div role="alert" style={{ ...panel, borderColor: '#fecaca', background: '#fef2f2', color: RED, display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '1rem', flexWrap: 'wrap' }}>
      {error}<button style={button} onClick={load}><RefreshCw size={13} /> Try again</button>
    </div>
  );
  if (!events) return null;

  const about = (e: ActivityItem) => {
    const d = e.details;
    return [d.label ? `“${d.label}”` : d.binding_id && `${d.kind === 'key_exchange' ? 'listener' : 'certificate'} ${d.binding_id}`, d.host && `on ${d.host}`, d.role, d.key_id && `key ${d.key_id}`, d.plan && `${d.plan} plan`, d.error_code && `reason: ${String(d.error_code).replace(/_/g, ' ')}`].filter(Boolean).join(' · ');
  };

  return (
    <section style={{ ...panel, color: TEXT, fontSize: '0.85rem', lineHeight: 1.55 }} aria-label="Activity">
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.75rem', flexWrap: 'wrap', marginBottom: '0.5rem' }}>
        <h3 style={{ ...heading, margin: 0 }}>Recent activity</h3>
        <button style={button} onClick={load} disabled={loading}><RefreshCw size={13} className={loading ? 'spin' : undefined} /> Refresh</button>
      </div>
      <div style={{ ...muted, marginBottom: '0.6rem' }}>
        The latest {events.length === 1 ? 'event' : `${events.length} events`}, newest first. The complete log, with the hashes that prove nothing was changed, is the audit export on the Automation page.
      </div>
      {error && <div role="alert" style={{ color: RED, marginBottom: '0.5rem' }}>Could not refresh: {error}</div>}
      {events.length === 0 ? <div style={muted}>Nothing has happened yet.</div> : (
        <ul style={{ listStyle: 'none', margin: 0, padding: 0 }}>
          {events.map(e => (
            <li key={e.seq} style={{ display: 'grid', gridTemplateColumns: 'minmax(130px, 150px) 1fr', gap: '0.8rem', padding: '0.45rem 0', borderTop: `1px solid ${LINE}` }}>
              <span style={{ ...muted, fontSize: '0.78rem' }}>{when(e.createdAt)}</span>
              <span style={{ minWidth: 0, overflowWrap: 'anywhere' }}>
                <span style={{ fontWeight: 700, color: BAD_EVENTS.has(e.eventType) ? RED : INK }}>{eventLabel(e.eventType, e.details.kind)}</span>
                {about(e) && <span> · {about(e)}</span>}
                <span style={{ display: 'block', ...muted, fontSize: '0.78rem' }}>By {actorText(e.actor)}{e.jobId ? ` · ${e.details.kind === 'key_exchange' ? 'change' : 'renewal'} ${e.jobId}` : ''}</span>
              </span>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
};

export const CertificatesHub: React.FC<{ tenant: string; canManage: boolean; onInventory?: () => void }> = ({ tenant, canManage, onInventory }) => {
  const [page, setPage] = useState<Page>('overview');
  // Where the automation page opens when the overview sends someone there.
  const [start, setStart] = useState<{ section: AutomationSection; open?: string; n: number }>({ section: 'certs', n: 0 });
  const toAutomation = (section: AutomationSection, open?: string) => { setStart(s => ({ section, open, n: s.n + 1 })); setPage('automation'); };

  const pages: [Page, string, React.ReactNode][] = [
    ['overview', 'Overview', <LayoutDashboard size={15} key="i" />],
    ['automation', 'Automation', <RotateCw size={15} key="i" />],
    ['activity', 'Activity', <History size={15} key="i" />],
  ];

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
      <div role="tablist" aria-label="Certificates" style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap', borderBottom: `1px solid ${LINE}`, paddingBottom: '0.75rem' }}>
        {pages.map(([id, label, icon]) => (
          <button key={id} role="tab" aria-selected={page === id} onClick={() => setPage(id)}
            style={{
              display: 'flex', alignItems: 'center', gap: '0.5rem', padding: '0.5rem 0.9rem', borderRadius: 7, cursor: 'pointer', fontSize: '0.82rem', fontFamily: 'inherit',
              background: page === id ? 'rgba(2, 132, 199, 0.108)' : 'transparent',
              border: page === id ? '1px solid rgba(2, 132, 199, 0.3)' : `1px solid ${LINE}`,
              color: page === id ? ACCENT : '#475569', fontWeight: page === id ? 600 : 500,
            }}>
            {icon}<span>{label}</span>
          </button>
        ))}
      </div>
      {page === 'overview' && <Overview tenant={tenant} onAutomation={toAutomation} onInventory={onInventory} />}
      {page === 'automation' && <CertAutomation key={start.n} tenant={tenant} canManage={canManage} initialSection={start.section} initialOpen={start.open} />}
      {page === 'activity' && <Activity tenant={tenant} />}
    </div>
  );
};

export default CertificatesHub;
