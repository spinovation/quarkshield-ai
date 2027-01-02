import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { AlertTriangle, ChevronDown, ChevronRight, Copy, Download, KeyRound, Pause, Play, Plus, RefreshCw, RotateCw, Server, ShieldCheck, Upload, X } from 'lucide-react';

/**
 * Certificate automation (CLM) for one tenant: the license, the certificates under
 * automation and when each renews, renewals, devices and approver keys.
 *
 * The console proposes and passes things on. It cannot approve: enrollments and grants
 * are signed by the tenant's approver with a key QuarkShield never holds, so every form
 * here either creates something that still needs a signature, or uploads a signed file.
 * Status, timing and every refusal come from the server; this view displays them.
 */

type LicenseState = 'none' | 'active' | 'expired' | 'suspended' | 'revoked';
interface License {
  state: LicenseState; plan: string | null; maxBindings: number; maxDevices: number; expiresAt: string | null;
  usage?: { bindings: number; devices: number; pendingCodes: number }; message: string;
}
interface Device {
  id: string; role: 'helper' | 'runner'; host: string; keySha256: string; keyProtection: string | null; status: 'active' | 'revoked';
  createdAt: string; lastSeenAt: string | null; revokedAt: string | null; revokedBy: string | null;
}
interface ApproverKey { keyId: string; label: string; status: 'active' | 'revoked'; registeredBy: string; createdAt: string; revokedAt: string | null; revokedBy: string | null }
interface Window { days: string[]; startUtc: string; endUtc: string }
type RenewalStatus = 'scheduled' | 'due' | 'in_progress' | 'held' | 'off';
interface Renewal {
  status: RenewalStatus; reason: string; dueAt: string | null; heldUntil: string | null;
  installed: { fingerprintSha256: string; serial: string | null; notBefore: string; notAfter: string; reportedAt: string } | null;
  windows: Window[] | null; windowOpenNow: boolean | null; nextWindowOpensAt: string | null;
}
interface Binding {
  id: string; deviceId: string; host: string; deviceStatus: string; label: string; paused: boolean; createdBy: string; createdAt: string;
  grant: {
    grantId: string; version: number; expiresAt: string; names: string[]; ca: string | null; action: string | null;
    kind?: 'certificate' | 'key_exchange';
    keyExchange?: { profile: string; classicalClients: 'allowed' | 'refused'; groups: string; maxChangesPerSevenDays: number; verifyAddress: string; verifySni: string } | null;
  } | null;
  renewal: Renewal | null;
}
interface Job {
  id: string; bindingId: string; grantVersion: number; trigger: string; kind?: string; state: string; inProgress: boolean; attempts: number;
  emergencyOrderId?: string | null;
  retryAt: string | null; waitingForWindowUntil: string | null;
  certificate: { fingerprintSha256: string; serial: string | null; notAfter: string } | null;
  errorCode: string | null; errorMessage: string | null; createdBy: string; createdAt: string; updatedAt: string; closedAt: string | null;
}
interface Revocation {
  id: string; bindingId: string; fingerprintSha256: string; serial: string; reason: string; revokeInUse: boolean;
  state: 'QUEUED' | 'REQUESTED' | 'FAILED' | 'CANCELLED'; alreadyRevoked: boolean | null; attempts: number; retryAt: string | null;
  errorCode: string | null; errorMessage: string | null; expiresAt: string; createdBy: string; createdAt: string; closedAt: string | null;
  // Whether the certificate authority has published the revocation. null until it accepted the request.
  confirmation?: {
    state: 'PENDING' | 'CONFIRMED' | 'NOT_PUBLISHED' | 'UNCONFIRMED' | 'EXPIRED'; checks: number; checkedAt: string | null; nextCheckAt: string | null;
    closedAt: string | null; revokedAt: string | null; source: string | null; message: string | null;
  } | null;
}
/** The approver's signed order to replace the certificates of some bindings at once, with the renewals it started. */
interface EmergencyOrder {
  id: string; reason: string; useBackupCa: boolean; bindingCount: number; expiresAt: string; createdBy: string; createdAt: string;
  jobs: { id: string; bindingId: string; state: string; inProgress: boolean; errorMessage: string | null;
    certificate: { fingerprintSha256: string; notAfter: string } | null; closedAt: string | null }[];
}
interface Data { license: License; bindings: Binding[]; jobs: Job[]; revocations: Revocation[]; emergencies: EmergencyOrder[]; devices: Device[]; keys: ApproverKey[]; maxKeys: number }

type Section = 'certs' | 'jobs' | 'emergency' | 'revocations' | 'devices' | 'keys';

const GREEN = '#15803d', AMBER = '#b45309', ORANGE = '#c2410c', RED = '#b91c1c', CYAN = '#0369a1', GREY = '#64748b';

const RENEWAL: Record<RenewalStatus, { label: string; color: string }> = {
  scheduled: { label: 'Scheduled', color: GREEN }, due: { label: 'Due now', color: AMBER },
  in_progress: { label: 'Renewing', color: CYAN }, held: { label: 'On hold', color: ORANGE }, off: { label: 'Off', color: GREY },
};
const JOB: Record<string, { label: string; color: string }> = {
  SCHEDULED: { label: 'Waiting to start', color: CYAN }, KEY_READY: { label: 'Key created', color: CYAN },
  ORDERED: { label: 'Ordered', color: CYAN }, ISSUED: { label: 'Certificate issued', color: CYAN },
  DEPLOYED: { label: 'Installed', color: CYAN }, VERIFIED: { label: 'Verified', color: CYAN },
  RETRY_WAIT: { label: 'Waiting to retry', color: AMBER }, NEEDS_ATTENTION: { label: 'Needs attention', color: RED },
  CLOSED: { label: 'Done', color: GREEN }, FAILED: { label: 'Failed', color: RED },
  ROLLED_BACK: { label: 'Rolled back', color: ORANGE }, CANCELLED: { label: 'Cancelled', color: GREY },
};
// A key exchange job has no key and no certificate. Its first step is the one on the host.
const KEX_JOB: Record<string, { label: string; color: string }> = {
  ...JOB, ISSUED: { label: 'Waiting for the helper', color: CYAN }, DEPLOYED: { label: 'Setting written', color: CYAN }, VERIFIED: { label: 'Checked', color: CYAN },
};
const KEX_PROFILE: Record<string, string> = {
  'kex-hybrid-default': 'Hybrid, general use (X25519 with ML-KEM-768)',
  'kex-cnsa2': 'Hybrid, CNSA 2.0 strength (P-384 with ML-KEM-1024)',
};
const REVOCATION: Record<Revocation['state'], { label: string; color: string }> = {
  QUEUED: { label: 'Waiting for the runner', color: CYAN }, REQUESTED: { label: 'Requested', color: CYAN },
  FAILED: { label: 'Not revoked', color: RED }, CANCELLED: { label: 'Withdrawn', color: GREY },
};
// "Requested" is what the certificate authority accepted. "Confirmed" is what it then published.
const CONFIRMATION: Record<NonNullable<Revocation['confirmation']>['state'], { label: string; color: string }> = {
  PENDING: { label: 'Requested, not yet confirmed', color: CYAN }, CONFIRMED: { label: 'Revoked and confirmed', color: GREEN },
  NOT_PUBLISHED: { label: 'Requested, cannot be confirmed', color: GREY }, UNCONFIRMED: { label: 'Requested, not confirmed', color: AMBER },
  EXPIRED: { label: 'Requested, expired before confirmed', color: GREY },
};
const EMERGENCY_REASON: Record<string, string> = {
  key_compromise: 'A private key may be known to someone else', ca_incident: 'The certificate authority is replacing certificates',
};
const REASON: Record<string, string> = {
  unspecified: 'No reason given', key_compromise: 'The private key may be known to someone else',
  superseded: 'Replaced by a newer certificate', cessation_of_operation: 'The service is no longer in use',
};
const LICENSE: Record<LicenseState, { label: string; color: string }> = {
  active: { label: 'Licensed', color: GREEN }, expired: { label: 'License ended', color: RED }, suspended: { label: 'License suspended', color: ORANGE },
  revoked: { label: 'License withdrawn', color: RED }, none: { label: 'Not licensed', color: GREY },
};

const card = (bg = '#ffffff'): React.CSSProperties => ({ background: bg, border: '1px solid #e2e8f0', borderRadius: 10, padding: '0.9rem 1rem' });
const button: React.CSSProperties = { background: '#f1f5f9', border: '1px solid #cbd5e1', borderRadius: 6, color: '#0f172a', padding: '0.45rem 0.8rem', fontSize: '0.8rem', fontWeight: 600, cursor: 'pointer', display: 'inline-flex', alignItems: 'center', gap: 6, font: 'inherit' };
const primary: React.CSSProperties = { ...button, background: '#0284c7', borderColor: '#0284c7', color: '#ffffff' };
const danger: React.CSSProperties = { ...button, background: '#fef2f2', borderColor: '#fca5a5', color: '#b91c1c' };
const field: React.CSSProperties = { width: '100%', boxSizing: 'border-box', background: '#ffffff', border: '1px solid #cbd5e1', borderRadius: 6, color: '#0f172a', padding: '0.5rem 0.65rem', fontSize: '0.82rem', font: 'inherit' };
const mono: React.CSSProperties = { fontFamily: 'monospace', fontSize: '0.74rem', overflowWrap: 'anywhere' };
const muted: React.CSSProperties = { color: GREY };

const Chip: React.FC<{ label: string; color: string }> = ({ label, color }) => (
  <span style={{ fontSize: '0.66rem', fontWeight: 800, padding: '2px 7px', borderRadius: 4, color, background: `${color}1f`, border: `1px solid ${color}33`, whiteSpace: 'nowrap' }}>{label}</span>
);

const plural = (n: number, word: string) => `${n.toLocaleString()} ${word}${n === 1 ? '' : 's'}`;
const day = (iso: string | null | undefined) => (iso ? String(iso).slice(0, 10) : 'Unknown');
/** Date and time in UTC, the clock that maintenance windows use. */
const when = (iso: string | null | undefined) => (iso ? `${new Date(iso).toISOString().slice(0, 16).replace('T', ' ')} UTC` : 'Unknown');
const sentence = (s: string) => (s ? s.charAt(0).toUpperCase() + s.slice(1) + (/[.!?]$/.test(s) ? '' : '.') : '');
const daysUntil = (iso: string) => Math.floor((new Date(iso).getTime() - Date.now()) / 86400000);
const ago = (iso: string | null) => {
  if (!iso) return 'never';
  const m = Math.floor((Date.now() - new Date(iso).getTime()) / 60000);
  if (m < 1) return 'just now';
  if (m < 60) return `${plural(m, 'minute')} ago`;
  if (m < 1440) return `${plural(Math.floor(m / 60), 'hour')} ago`;
  return `${plural(Math.floor(m / 1440), 'day')} ago`;
};
const DAY_NAME: Record<string, string> = { MON: 'Mon', TUE: 'Tue', WED: 'Wed', THU: 'Thu', FRI: 'Fri', SAT: 'Sat', SUN: 'Sun' };
const windowText = (w: Window) => `${w.days.map(d => DAY_NAME[d] || d).join(', ')} ${w.startUtc} to ${w.endUtc} UTC`;

/** What the helper does to the service after the files are in place, e.g. "nginx.reload". */
const actionText = (a: string | null) => {
  if (!a) return 'Unknown';
  if (a === 'none') return 'Nothing (the files are replaced, the service is left alone)';
  const [service, verb] = a.split('.');
  return verb ? `${verb.charAt(0).toUpperCase()}${verb.slice(1)} ${service}` : a;
};

const Copyable: React.FC<{ text: string; label: string; show?: string }> = ({ text, label, show = 'Copy' }) => {
  const [done, setDone] = useState(false);
  const copy = async () => {
    try { await navigator.clipboard.writeText(text); setDone(true); setTimeout(() => setDone(false), 1500); } catch { /* the text stays selectable */ }
  };
  return <button type="button" style={{ ...button, padding: '0.25rem 0.55rem', fontSize: '0.74rem' }} onClick={copy} aria-label={label}><Copy size={12} /> {done ? 'Copied' : show}</button>;
};

/** A change that cannot be undone asks once more, in place. */
const ConfirmButton: React.FC<{ label: string; confirm: string; busy: boolean; onConfirm: () => void; icon?: React.ReactNode }> = ({ label, confirm, busy, onConfirm, icon }) => {
  const [asking, setAsking] = useState(false);
  if (!asking) return <button type="button" style={button} disabled={busy} onClick={() => setAsking(true)}>{icon}{label}</button>;
  return (
    <span style={{ display: 'inline-flex', gap: 6, flexWrap: 'wrap' }}>
      <button type="button" style={danger} disabled={busy} onClick={() => { setAsking(false); onConfirm(); }}>{confirm}</button>
      <button type="button" style={button} disabled={busy} onClick={() => setAsking(false)}>Keep</button>
    </span>
  );
};

const readJsonFile = (file: File | undefined, into: (text: string) => void) => {
  if (!file) return;
  const r = new FileReader();
  r.onload = () => into(String(r.result || ''));
  r.readAsText(file);
};

export const CertAutomation: React.FC<{ tenant: string; canManage: boolean; initialSection?: Section; initialOpen?: string }> = ({ tenant, canManage, initialSection = 'certs', initialOpen }) => {
  const [data, setData] = useState<Data | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [section, setSection] = useState<Section>(initialSection);
  const [open, setOpen] = useState<string | null>(initialOpen || null);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<{ ok: boolean; text: string } | null>(null);
  const [form, setForm] = useState<null | 'binding' | 'grant' | 'code' | 'key' | 'revocation' | 'emergency'>(null);
  // What the administrator has ticked while preparing an emergency order for the approver.
  const [urgentPick, setUrgentPick] = useState<string[]>([]);
  const [urgentReason, setUrgentReason] = useState<'key_compromise' | 'ca_incident'>('key_compromise');
  const [urgentBackup, setUrgentBackup] = useState(false);
  const [certText, setCertText] = useState('');
  const [jobBinding, setJobBinding] = useState('');
  // Results that are shown once and are needed by someone else.
  const [forGrant, setForGrant] = useState<{ label: string; json: string } | null>(null);
  const [code, setCode] = useState<{ code: string; role: string; host: string; expiresAt: string } | null>(null);
  // Form values.
  const [bindingDevice, setBindingDevice] = useState('');
  const [bindingLabel, setBindingLabel] = useState('');
  const [signedText, setSignedText] = useState('');
  const [codeRole, setCodeRole] = useState<'helper' | 'runner'>('helper');
  const [codeHost, setCodeHost] = useState('');
  const alive = useRef(true);
  // The message about a change is shown at the top, so bring it into view.
  const noticeRef = useRef<HTMLDivElement>(null);
  useEffect(() => { if (notice) noticeRef.current?.scrollIntoView({ block: 'nearest', behavior: 'smooth' }); }, [notice]);
  useEffect(() => { alive.current = true; return () => { alive.current = false; }; }, []);

  const call = useCallback(async (method: string, path: string, body?: unknown) => {
    const sep = path.includes('?') ? '&' : '?';
    const res = await fetch(`/api/clm${path}${sep}tenant=${encodeURIComponent(tenant)}`, {
      method, credentials: 'include',
      headers: body === undefined ? undefined : { 'Content-Type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const json = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(json.error || `The server answered ${res.status}.`);
    return json;
  }, [tenant]);

  const load = useCallback(async (quiet = false) => {
    if (!quiet) setLoading(true);
    try {
      const license: License = await call('GET', '/license');
      if (license.state === 'none') {
        if (alive.current) { setData({ license, bindings: [], jobs: [], revocations: [], emergencies: [], devices: [], keys: [], maxKeys: 0 }); setError(null); }
      } else {
        const [b, j, d, k, v, e] = await Promise.all([call('GET', '/bindings'), call('GET', '/jobs'), call('GET', '/devices'), call('GET', '/approver-keys'), call('GET', '/revocations'), call('GET', '/emergency-orders')]);
        if (alive.current) { setData({ license, bindings: b.bindings, jobs: j.jobs, revocations: v.revocations, emergencies: e.orders, devices: d.devices, keys: k.keys, maxKeys: k.maxActive }); setError(null); }
      }
    } catch (err: any) {
      if (alive.current) setError(err.message || 'Could not load certificate automation.');
    }
    if (alive.current) setLoading(false);
  }, [call]);

  useEffect(() => { setData(null); load(); }, [load]);

  // While a renewal is running, the page follows it.
  const running = !!data?.jobs.some(j => j.inProgress) || !!data?.revocations.some(r => r.state === 'QUEUED');
  useEffect(() => {
    if (!running) return;
    const t = setInterval(() => { if (!document.hidden) load(true); }, 15000);
    return () => clearInterval(t);
  }, [running, load]);

  /** Runs one change, says what happened, and reloads. */
  const act = async (done: string, fn: () => Promise<unknown>, after?: (result: any) => void) => {
    setBusy(true); setNotice(null);
    try {
      const result = await fn();
      if (!alive.current) return;
      setNotice({ ok: true, text: done });
      after?.(result);
      await load(true);
    } catch (err: any) {
      if (alive.current) setNotice({ ok: false, text: err.message || 'That did not work.' });
    }
    if (alive.current) setBusy(false);
  };

  const parseSigned = (): unknown | null => {
    try { const v = JSON.parse(signedText); if (v && typeof v === 'object') return v; } catch { /* reported below */ }
    setNotice({ ok: false, text: 'That is not a signed file. Paste the whole file the approver tool wrote, or choose the file.' });
    return null;
  };

  const exportAudit = async () => {
    setBusy(true); setNotice(null);
    try {
      const out = await call('GET', '/audit/export');
      const url = URL.createObjectURL(new Blob([JSON.stringify(out, null, 2)], { type: 'application/json' }));
      const a = document.createElement('a');
      a.href = url; a.download = `clm-audit-${tenant}-${new Date().toISOString().slice(0, 10)}.json`;
      document.body.appendChild(a); a.click(); document.body.removeChild(a);
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (err: any) {
      setNotice({ ok: false, text: err.message || 'Could not export the audit log.' });
    }
    setBusy(false);
  };

  const bindingById = useMemo(() => new Map((data?.bindings || []).map(b => [b.id, b])), [data]);
  const deviceById = useMemo(() => new Map((data?.devices || []).map(d => [d.id, d])), [data]);

  if (loading && !data) return <div role="status" style={{ color: GREY, padding: '1.5rem', textAlign: 'center' }}><RefreshCw size={16} className="spin" style={{ verticalAlign: '-3px', marginRight: 8 }} />Loading certificate automation…</div>;
  if (error && !data) return (
    <div role="alert" style={{ ...card('#fef2f2'), color: '#b91c1c', display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '1rem', flexWrap: 'wrap' }}>
      {error}<button style={button} onClick={() => load()}><RefreshCw size={13} /> Try again</button>
    </div>
  );
  if (!data) return null;

  const { license, bindings, jobs, revocations, emergencies, devices, keys } = data;
  // An emergency order replaces certificates. A listener with a key exchange grant, or a binding without a grant, cannot be in one.
  const urgentChoices = bindings.filter(b => b.grant && b.grant.kind !== 'key_exchange');
  const urgentPicked = urgentChoices.filter(b => urgentPick.includes(b.id));
  const urgentCommand = [
    `quarkshield-approver sign-emergency --key approver.key --reason ${urgentReason}${urgentBackup ? ' --backup-ca' : ''}`,
    ...urgentPicked.map(b => `  --grant <signed grant file of "${b.label}", ${b.grant!.grantId} version ${b.grant!.version}>`),
    '  --out emergency.signed.json',
  ].join(' \\\n');
  const lic = LICENSE[license.state];
  const active = license.state === 'active';
  const mayAdd = canManage && active;
  const helpers = devices.filter(d => d.role === 'helper' && d.status === 'active');
  const activeKeys = keys.filter(k => k.status === 'active').length;
  const shownJobs = jobBinding ? jobs.filter(j => j.bindingId === jobBinding) : jobs;
  const toggleForm = (f: typeof form) => { setForm(form === f ? null : f); setSignedText(''); setCertText(''); setNotice(null); };

  const header = (
    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '0.75rem', flexWrap: 'wrap', marginBottom: '0.8rem' }}>
      <div>
        <h3 style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontSize: '1.05rem', fontWeight: 800, color: '#0f172a', margin: 0 }}>
          <RotateCw size={18} color={CYAN} /> Certificate automation <Chip {...lic} />
        </h3>
        <div style={{ ...muted, fontSize: '0.78rem' }}>
          {license.plan ? `${license.plan.charAt(0).toUpperCase()}${license.plan.slice(1)} license` : 'License'}
          {license.usage && ` · ${license.usage.bindings} of ${plural(license.maxBindings, 'certificate')} · ${license.usage.devices} of ${plural(license.maxDevices, 'device')}`}
          {license.expiresAt && ` · ${new Date(license.expiresAt).getTime() > Date.now() ? 'ends' : 'ended'} ${day(license.expiresAt)}`}
        </div>
      </div>
      <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
        <button style={button} onClick={() => load()} disabled={loading}><RefreshCw size={13} className={loading ? 'spin' : undefined} /> Refresh</button>
        <button style={button} onClick={exportAudit} disabled={busy}><Download size={13} /> Export audit log</button>
      </div>
    </div>
  );

  // The console shows this screen only to a tenant with a license on record.
  if (license.state === 'none') return null;

  const sections: [Section, string, number][] = [
    ['certs', 'Managed certificates', bindings.length], ['jobs', 'Renewals', jobs.length], ['emergency', 'Emergency rotation', emergencies.length], ['revocations', 'Revocations', revocations.length],
    ['devices', 'Devices', devices.filter(d => d.status === 'active').length], ['keys', 'Approver keys', activeKeys],
  ];

  return (
    <div style={{ marginTop: '0.5rem', color: '#334155', fontSize: '0.85rem', lineHeight: 1.55 }}>
      {header}

      {!active && <div role="status" style={{ ...card('#fff7ed'), color: '#9a3412', marginBottom: '0.8rem' }}>{license.message} You can still read everything here, pause a certificate, cancel a renewal, revoke a device and export the audit log. Nothing new can be added or started.</div>}
      {!canManage && <div style={{ ...card(), ...muted, marginBottom: '0.8rem' }}>Only a tenant administrator can change certificate automation. You can read everything here.</div>}
      {error && <div role="alert" style={{ ...card('#fef2f2'), color: '#b91c1c', marginBottom: '0.8rem' }}>Could not refresh: {error}</div>}
      {notice && (
        <div ref={noticeRef} role={notice.ok ? 'status' : 'alert'} style={{ ...card(notice.ok ? '#f0fdf4' : '#fef2f2'), color: notice.ok ? '#166534' : '#b91c1c', marginBottom: '0.8rem', display: 'flex', justifyContent: 'space-between', gap: '0.75rem', alignItems: 'flex-start' }}>
          <span>{notice.text}</span>
          <button type="button" aria-label="Dismiss" onClick={() => setNotice(null)} style={{ background: 'none', border: 'none', color: 'inherit', cursor: 'pointer', padding: 0 }}><X size={14} /></button>
        </div>
      )}

      <div role="tablist" aria-label="Certificate automation" style={{ display: 'flex', gap: '0.4rem', flexWrap: 'wrap', marginBottom: '0.9rem' }}>
        {sections.map(([id, label, count]) => (
          <button key={id} role="tab" aria-selected={section === id} onClick={() => { setSection(id); setForm(null); setOpen(null); }}
            style={{ ...button, background: section === id ? 'rgba(2,132,199,0.1)' : 'transparent', borderColor: section === id ? '#0284c7' : '#e2e8f0', color: section === id ? '#0284c7' : GREY }}>
            {label} <span style={{ fontWeight: 800 }}>{count}</span>
          </button>
        ))}
      </div>

      {/* MANAGED CERTIFICATES */}
      {section === 'certs' && (
        <>
          {mayAdd && (
            <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap', marginBottom: '0.8rem' }}>
              <button style={button} onClick={() => toggleForm('binding')} aria-expanded={form === 'binding'}><Plus size={13} /> Add a certificate</button>
              <button style={button} onClick={() => toggleForm('grant')} aria-expanded={form === 'grant'}><Upload size={13} /> Upload a signed grant</button>
            </div>
          )}

          {form === 'binding' && (
            <form style={{ ...card(), marginBottom: '0.8rem' }} onSubmit={e => {
              e.preventDefault();
              act(`Added "${bindingLabel.trim()}". Nothing happens for it until your approver signs a grant.`,
                () => call('POST', '/bindings', { deviceId: bindingDevice, label: bindingLabel.trim() }),
                r => { setForGrant({ label: r.binding.label, json: JSON.stringify(r.forGrant, null, 2) }); setForm(null); setBindingLabel(''); });
            }}>
              <div style={{ fontWeight: 700, color: '#0f172a', marginBottom: '0.5rem' }}>Add a certificate to automation</div>
              {helpers.length === 0 ? (
                <div style={muted}>Enroll a helper device first. A helper is the web server that holds the certificate. Open the Devices section to create an enrollment code.</div>
              ) : (
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: '0.7rem', alignItems: 'end' }}>
                  <label>Web server (helper)
                    <select required value={bindingDevice} onChange={e => setBindingDevice(e.target.value)} style={field}>
                      <option value="">Choose a helper</option>
                      {helpers.map(d => <option key={d.id} value={d.id}>{d.host}</option>)}
                    </select>
                  </label>
                  <label>Name for this certificate
                    <input required maxLength={80} value={bindingLabel} onChange={e => setBindingLabel(e.target.value)} placeholder="portal on web04" style={field} />
                  </label>
                  <button type="submit" style={primary} disabled={busy}>Add</button>
                </div>
              )}
            </form>
          )}

          {form === 'grant' && (
            <form style={{ ...card(), marginBottom: '0.8rem' }} onSubmit={e => {
              e.preventDefault();
              const grant = parseSigned();
              if (grant) act('The grant was accepted. Each device picks it up the next time it fetches its grants.', () => call('POST', '/grants', { grant }), () => { setForm(null); setSignedText(''); });
            }}>
              <div style={{ fontWeight: 700, color: '#0f172a' }}>Upload a signed grant</div>
              <div style={{ ...muted, marginBottom: '0.5rem' }}>The approver writes this file with <span style={mono}>quarkshield-approver sign-grant</span>. The console checks the signature and stores it. It cannot change it.</div>
              <input type="file" accept=".json,application/json" aria-label="Signed grant file" onChange={e => readJsonFile(e.target.files?.[0], setSignedText)} style={{ marginBottom: '0.5rem', color: GREY }} />
              <textarea required rows={5} value={signedText} onChange={e => setSignedText(e.target.value)} aria-label="Signed grant" placeholder="Or paste the contents of grant.signed.json" style={{ ...field, ...mono }} />
              <button type="submit" style={{ ...primary, marginTop: '0.5rem' }} disabled={busy}><Upload size={13} /> Upload</button>
            </form>
          )}

          {forGrant && (
            <div style={{ ...card('#f0f9ff'), marginBottom: '0.8rem' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', gap: '0.75rem', flexWrap: 'wrap', alignItems: 'center' }}>
                <span style={{ fontWeight: 700, color: '#0f172a' }}>Send this to your approver for "{forGrant.label}"</span>
                <span style={{ display: 'inline-flex', gap: 6 }}>
                  <Copyable text={forGrant.json} label="Copy the details for the approver" />
                  <button type="button" style={{ ...button, padding: '0.25rem 0.55rem', fontSize: '0.74rem' }} onClick={() => setForGrant(null)}>Close</button>
                </span>
              </div>
              <div style={muted}>The approver puts these three values in the grant, signs it, and gives you the signed file to upload here. They stay available under the certificate below.</div>
              <pre style={{ ...mono, margin: '0.5rem 0 0', color: '#0f172a', whiteSpace: 'pre-wrap' }}>{forGrant.json}</pre>
            </div>
          )}

          {bindings.length === 0 ? (
            <div style={{ ...card(), ...muted }}>
              No certificates under automation yet. The order is: register an approver key, enroll a helper and a runner, add a certificate here, then upload the grant your approver signs for it.
            </div>
          ) : bindings.map(b => {
            const r = b.renewal;
            const kex = b.grant?.kind === 'key_exchange' ? b.grant.keyExchange || null : null;
            // The newest change that ended says what the listener was left with.
            const lastKex = kex ? jobs.find(j => j.bindingId === b.id && !j.inProgress && j.state !== 'CANCELLED') : undefined;
            const kexChip = !r ? { label: 'Unknown', color: GREY }
              : r.status === 'in_progress' ? { label: 'Changing', color: CYAN }
              : !r.reason.startsWith('a key exchange change is started by hand') ? RENEWAL.off
              : lastKex?.state === 'CLOSED' ? { label: 'Applied', color: GREEN }
              : lastKex?.state === 'ROLLED_BACK' ? { label: 'Rolled back', color: ORANGE }
              : { label: 'Not applied yet', color: AMBER };
            const chip = !b.grant ? { label: 'Needs a grant', color: AMBER } : kex ? kexChip : r ? RENEWAL[r.status] : { label: 'Unknown', color: GREY };
            const isOpen = open === b.id;
            const left = r?.installed ? daysUntil(r.installed.notAfter) : null;
            const current = jobs.find(j => j.bindingId === b.id && j.inProgress);
            const helperKey = deviceById.get(b.deviceId)?.keySha256;
            return (
              <div key={b.id} style={{ ...card(), padding: 0, marginBottom: '0.45rem', borderLeft: `3px solid ${chip.color}` }}>
                <button onClick={() => setOpen(isOpen ? null : b.id)} aria-expanded={isOpen}
                  style={{ width: '100%', background: 'none', border: 'none', color: 'inherit', font: 'inherit', textAlign: 'left', cursor: 'pointer', padding: '0.6rem 0.8rem', display: 'flex', gap: '0.8rem', alignItems: 'center', flexWrap: 'wrap' }}>
                  {isOpen ? <ChevronDown size={14} color="#64748b" /> : <ChevronRight size={14} color="#64748b" />}
                  <span style={{ flex: '1 1 220px', minWidth: 0 }}>
                    <span style={{ fontWeight: 700, color: '#0f172a', overflowWrap: 'anywhere' }}>{b.label}</span>
                    <span style={{ display: 'block', fontSize: '0.74rem', ...muted, overflowWrap: 'anywhere' }}>
                      {b.grant?.names.length ? b.grant.names.slice(0, 3).join(', ') + (b.grant.names.length > 3 ? ` and ${b.grant.names.length - 3} more` : '') : 'No names yet'} · on {b.host}
                    </span>
                  </span>
                  <span style={{ flex: '1 1 200px', minWidth: 0, fontSize: '0.78rem' }}>
                    {kex ? (
                      <>
                        <span style={{ color: '#0f172a', fontWeight: 700 }}>Hybrid key exchange</span>
                        <span style={{ display: 'block', ...muted }}>{kex.classicalClients === 'refused' ? 'Older clients are turned away' : 'Older clients can still connect'}</span>
                      </>
                    ) : r?.installed ? (
                      <>
                        <span style={{ color: left! < 0 ? RED : '#0f172a', fontWeight: 700 }}>{left! < 0 ? `Expired ${day(r.installed.notAfter)}` : `Ends ${day(r.installed.notAfter)}`}</span>
                        <span style={{ display: 'block', ...muted }}>{r.dueAt ? `Renewal ${new Date(r.dueAt).getTime() <= Date.now() ? 'was due' : 'due'} ${day(r.dueAt)}` : 'No renewal date'}</span>
                      </>
                    ) : <span style={muted}>No installed certificate reported</span>}
                  </span>
                  <span style={{ flex: '0 0 auto', display: 'flex', gap: 6, alignItems: 'center' }}>
                    {current?.state === 'NEEDS_ATTENTION' && <AlertTriangle size={15} color={RED} aria-label={kex ? 'A change needs attention' : 'A renewal needs attention'} />}
                    <Chip {...chip} />
                  </span>
                </button>
                {isOpen && (
                  <div style={{ borderTop: '1px solid #e2e8f0', padding: '0.7rem 0.9rem 0.8rem', fontSize: '0.78rem' }}>
                    <div style={{ color: '#0f172a', marginBottom: '0.5rem' }}>
                      {!b.grant ? 'Waiting for a signed grant. Send the details below to your approver, then upload the signed file.' : r ? sentence(r.reason) : 'The renewal status could not be worked out.'}
                      {r?.status === 'held' && r.heldUntil && ` The next automatic try is after ${when(r.heldUntil)}.`}
                    </div>
                    <dl style={{ display: 'grid', gridTemplateColumns: 'minmax(130px, max-content) 1fr', gap: '0.2rem 1rem', margin: '0 0 0.7rem' }}>
                      {([
                        kex && ['Key exchange', KEX_PROFILE[kex.profile] || kex.profile],
                        kex && ['Groups the grant asks for', <span style={mono}>{kex.groups}</span>],
                        kex && ['Older clients', kex.classicalClients === 'refused'
                          ? 'Turned away. Every client must support the hybrid group.'
                          : 'Can still connect, with a classical group. Their traffic is not protected against a later quantum computer.'],
                        kex && ['Checked at', `${kex.verifyAddress}, as ${kex.verifySni}, with two test handshakes after each change`],
                        kex && ['Changes allowed', `${kex.maxChangesPerSevenDays} in 7 days`],
                        kex && lastKex && ['Last change', `${(KEX_JOB[lastKex.state] || { label: lastKex.state }).label}${lastKex.closedAt ? `, ${when(lastKex.closedAt)}` : ''}`],
                        !kex && ['Installed certificate', r?.installed ? `Valid ${day(r.installed.notBefore)} to ${day(r.installed.notAfter)} · reported ${ago(r.installed.reportedAt)}` : 'Not reported by the helper'],
                        r?.installed && ['SHA-256', <span style={mono}>{r.installed.fingerprintSha256}</span>],
                        b.grant && ['Grant', `Version ${b.grant.version} · ends ${day(b.grant.expiresAt)}${daysUntil(b.grant.expiresAt) < 30 ? ' (ask your approver for a new one)' : ''}`],
                        b.grant && !kex && ['Certificate authority', b.grant.ca || 'Unknown'],
                        b.grant && ['After ' + (kex ? 'the change' : 'install'), actionText(b.grant.action)],
                        r?.windows && ['Maintenance windows', r.windows.length === 0 ? 'Any time' : (
                          <>
                            {r.windows.map(windowText).join('; ')}
                            <span style={{ display: 'block', ...muted }}>{r.windowOpenNow ? 'A window is open now.' : r.nextWindowOpensAt ? `The next window opens ${when(r.nextWindowOpensAt)}.` : ''} {kex ? 'The change waits for a window.' : 'Only the install step waits for a window.'}</span>
                          </>
                        )],
                        ['Binding ID', <span style={mono}>{b.id}</span>],
                        helperKey && ['Helper key thumbprint', <span style={mono}>{helperKey}</span>],
                      ].filter(Boolean) as [string, React.ReactNode][]).map(([k, v]) => (
                        <React.Fragment key={k}>
                          <dt style={muted}>{k}</dt>
                          <dd style={{ margin: 0, color: '#0f172a', overflowWrap: 'anywhere' }}>{v}</dd>
                        </React.Fragment>
                      ))}
                    </dl>
                    <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
                      {mayAdd && kex && !current && !b.paused && (
                        <ConfirmButton label="Apply now" confirm="Apply the key exchange" busy={busy} icon={<Play size={13} />}
                          onConfirm={() => act(`The key exchange change for "${b.label}" has started. The helper writes the setting in the next maintenance window, checks it, and puts the old setting back if the check fails.`,
                            () => call('POST', '/jobs', { bindingId: b.id }), () => { setJobBinding(b.id); setSection('jobs'); })} />
                      )}
                      {mayAdd && b.grant && !kex && !current && !b.paused && (
                        <ConfirmButton label="Renew now" confirm="Start the renewal" busy={busy} icon={<Play size={13} />}
                          onConfirm={() => act(`A renewal of "${b.label}" has started.`, () => call('POST', '/jobs', { bindingId: b.id }), () => { setJobBinding(b.id); setSection('jobs'); })} />
                      )}
                      {canManage && (b.paused
                        ? <button style={button} disabled={busy} onClick={() => act(`Automation is on again for "${b.label}".`, () => call('POST', `/bindings/${b.id}/pause`, { paused: false }))}><Play size={13} /> Resume automation</button>
                        : <button style={button} disabled={busy} onClick={() => act(`Automation is paused for "${b.label}". A renewal that is switching certificates still finishes.`, () => call('POST', `/bindings/${b.id}/pause`, { paused: true }))}><Pause size={13} /> Pause automation</button>)}
                      <button style={button} onClick={() => { setJobBinding(b.id); setSection('jobs'); }}>Show {kex ? 'changes' : 'renewals'} ({jobs.filter(j => j.bindingId === b.id).length})</button>
                      {helperKey && <Copyable label="Copy the details for the approver" show="Copy details for the approver" text={JSON.stringify({ tenant, binding_id: b.id, device_key_sha256: helperKey }, null, 2)} />}
                    </div>
                  </div>
                )}
              </div>
            );
          })}
        </>
      )}

      {/* RENEWALS */}
      {section === 'jobs' && (
        <>
          {bindings.length > 0 && (
            <label style={{ display: 'block', marginBottom: '0.8rem', maxWidth: 360 }}>Show renewals for
              <select value={jobBinding} onChange={e => setJobBinding(e.target.value)} style={field}>
                <option value="">All certificates</option>
                {bindings.map(b => <option key={b.id} value={b.id}>{b.label}</option>)}
              </select>
            </label>
          )}
          {jobs.length === 200 && <div style={{ color: AMBER, marginBottom: '0.6rem' }}>Showing the newest 200 renewals.</div>}
          {shownJobs.length === 0 ? (
            <div style={{ ...card(), ...muted }}>
              {jobBinding ? 'No renewals for this certificate yet.' : 'No renewals yet. One starts by itself when a certificate reaches the renewal point in its grant, or when an administrator chooses Renew now.'}
            </div>
          ) : shownJobs.map(j => {
            const kx = j.kind === 'key_exchange';
            const urgent = !!j.emergencyOrderId;
            const s = j.waitingForWindowUntil ? { label: 'Waiting for a window', color: AMBER } : (kx ? KEX_JOB : JOB)[j.state] || { label: j.state, color: GREY };
            const b = bindingById.get(j.bindingId);
            return (
              <div key={j.id} style={{ ...card(), marginBottom: '0.45rem', borderLeft: `3px solid ${s.color}`, display: 'flex', gap: '0.8rem', alignItems: 'center', flexWrap: 'wrap', padding: '0.6rem 0.8rem' }}>
                <span style={{ flex: '1 1 220px', minWidth: 0 }}>
                  <span style={{ fontWeight: 700, color: '#0f172a', overflowWrap: 'anywhere' }}>{b?.label || j.bindingId}</span>
                  <span style={{ display: 'block', fontSize: '0.74rem', ...muted }}>
                    {kx && 'Key exchange change · '}{urgent && 'Emergency rotation · '}{j.trigger === 'expiry' || j.trigger === 'ari' ? 'Started automatically' : urgent ? `Order uploaded by ${j.createdBy}` : `Started by ${j.createdBy}`} · {when(j.createdAt)}
                  </span>
                </span>
                <span style={{ flex: '2 1 260px', minWidth: 0, fontSize: '0.78rem', overflowWrap: 'anywhere' }}>
                  {kx && j.waitingForWindowUntil ? `The setting is written when the maintenance window opens, ${when(j.waitingForWindowUntil)}.`
                    : kx && j.state === 'NEEDS_ATTENTION' ? 'The helper could not finish the change or put the old setting back. Check the web server, then cancel this change to close it.'
                    : kx && j.state === 'CLOSED' ? 'The listener negotiates the hybrid group, and older clients are treated as the grant says.'
                    : kx && j.state === 'ROLLED_BACK' ? 'The change was not kept. The previous setting is in place.'
                    : j.waitingForWindowUntil ? `The certificate is issued. It is installed when the maintenance window opens, ${when(j.waitingForWindowUntil)}.`
                    : j.state === 'RETRY_WAIT' ? `Attempt ${j.attempts} did not finish. The next try is after ${when(j.retryAt)}.`
                    : j.state === 'NEEDS_ATTENTION' && j.errorCode === 'old_key_compromised' ? 'The new certificate is not in service yet, and the helper did not put the old one back because its key may be known to someone else. Check the web server now, then cancel this renewal to close it.'
                    : j.state === 'NEEDS_ATTENTION' ? 'The helper could not finish or undo the switch. Check the web server, then cancel this renewal to close it.'
                    : j.state === 'CLOSED' && j.certificate ? `New certificate installed. It ends ${day(j.certificate.notAfter)}.`
                    : j.inProgress ? 'In progress.' : j.closedAt ? `Ended ${when(j.closedAt)}.` : ''}
                  {j.errorMessage && <span style={{ display: 'block', color: j.inProgress && j.state !== 'NEEDS_ATTENTION' ? AMBER : '#b91c1c' }}>{sentence(j.errorMessage)}</span>}
                  <span style={{ display: 'block', ...mono, ...muted }}>{j.id}</span>
                </span>
                <span style={{ flex: '0 0 auto', display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
                  <Chip {...s} />
                  {canManage && j.inProgress && (
                    <ConfirmButton label="Cancel" confirm={kx ? 'Cancel this change' : 'Cancel this renewal'} busy={busy}
                      onConfirm={() => act(kx ? 'The key exchange change was cancelled.' : 'The renewal was cancelled. The certificate is not renewed automatically for one day.', () => call('POST', `/jobs/${j.id}/cancel`))} />
                  )}
                </span>
              </div>
            );
          })}
        </>
      )}

      {/* EMERGENCY ROTATION */}
      {section === 'emergency' && (
        <>
          <div style={{ ...card(), ...muted, marginBottom: '0.8rem' }}>
            An emergency rotation replaces certificates now, without waiting for a maintenance window and without counting against the weekly limit in the grant. Use it when a private key may be known to someone else, or when the certificate authority is about to revoke certificates. Only your approver can order it, with <span style={mono}>quarkshield-approver sign-emergency</span>. Each device checks the signed order before it acts. Everything else still follows the grant: the names, the key rules, the reload and the check afterwards.
          </div>
          {mayAdd && (
            <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap', marginBottom: '0.8rem' }}>
              <button style={button} onClick={() => toggleForm('emergency')} aria-expanded={form === 'emergency'}><Upload size={13} /> Upload a signed emergency order</button>
            </div>
          )}
          {form === 'emergency' && (
            <form style={{ ...card(), marginBottom: '0.8rem' }} onSubmit={e => {
              e.preventDefault();
              const order = parseSigned();
              if (order) act('The emergency order was accepted. A renewal was started for each certificate it names.',
                () => call('POST', '/emergency-orders', { order }), () => { setForm(null); setSignedText(''); });
            }}>
              <div style={{ fontWeight: 700, color: '#0f172a' }}>Upload a signed emergency order</div>
              <div style={{ ...muted, marginBottom: '0.5rem' }}>The console checks the signature, stores the order and starts one renewal for each certificate it names. A renewal already running for one of them is cancelled. If any of them cannot start, nothing starts.</div>
              <input type="file" accept=".json,application/json" aria-label="Signed emergency order file" onChange={e => readJsonFile(e.target.files?.[0], setSignedText)} style={{ marginBottom: '0.5rem', color: GREY }} />
              <textarea required rows={5} value={signedText} onChange={e => setSignedText(e.target.value)} aria-label="Signed emergency order" placeholder="Or paste the contents of emergency.signed.json" style={{ ...field, ...mono }} />
              <button type="submit" style={{ ...primary, marginTop: '0.5rem' }} disabled={busy}><Upload size={13} /> Upload and start</button>
            </form>
          )}

          {mayAdd && urgentChoices.length > 0 && (
            <div style={{ ...card(), marginBottom: '0.8rem' }}>
              <div style={{ fontWeight: 700, color: '#0f172a' }}>Prepare an order for your approver</div>
              <div style={{ ...muted, marginBottom: '0.6rem' }}>Choose the certificates to replace. The console writes the command for the approver. It cannot sign the order.</div>
              <fieldset style={{ border: 'none', padding: 0, margin: '0 0 0.6rem' }}>
                <legend style={{ fontWeight: 600, color: '#0f172a', padding: 0, marginBottom: 4 }}>Certificates</legend>
                {urgentChoices.map(b => (
                  <label key={b.id} style={{ display: 'flex', gap: 8, alignItems: 'baseline', padding: '2px 0' }}>
                    <input type="checkbox" checked={urgentPick.includes(b.id)} onChange={e => setUrgentPick(e.target.checked ? [...urgentPick, b.id] : urgentPick.filter(x => x !== b.id))} />
                    <span><span style={{ fontWeight: 600, color: '#0f172a' }}>{b.label}</span> <span style={muted}>on {b.host} · {b.grant!.names.join(', ')}</span></span>
                  </label>
                ))}
              </fieldset>
              <label style={{ display: 'block', maxWidth: 420, marginBottom: '0.5rem' }}>Reason
                <select value={urgentReason} onChange={e => setUrgentReason(e.target.value as typeof urgentReason)} style={field}>
                  <option value="key_compromise">A private key may be known to someone else</option>
                  <option value="ca_incident">The certificate authority is replacing certificates</option>
                </select>
              </label>
              {urgentReason === 'key_compromise' && <div style={{ color: AMBER, fontSize: '0.78rem', marginBottom: '0.5rem' }}>With this reason the helper never puts the old certificate back. If the new one cannot be put in service, the renewal stops and a person must look at the web server.</div>}
              <label style={{ display: 'flex', gap: 8, alignItems: 'baseline', marginBottom: '0.6rem' }}>
                <input type="checkbox" checked={urgentBackup} onChange={e => setUrgentBackup(e.target.checked)} />
                <span>Order from the backup certificate authority <span style={muted}>(only when every chosen grant names one)</span></span>
              </label>
              {urgentPicked.length === 0 ? <div style={muted}>Choose at least one certificate to see the command.</div> : (
                <>
                  <div style={{ display: 'flex', justifyContent: 'space-between', gap: '0.5rem', alignItems: 'center', flexWrap: 'wrap' }}>
                    <span style={{ fontWeight: 600, color: '#0f172a' }}>Send this to your approver</span>
                    <Copyable text={urgentCommand} label="Copy the command" />
                  </div>
                  <pre style={{ ...mono, margin: '0.4rem 0 0', color: '#0f172a', whiteSpace: 'pre-wrap' }}>{urgentCommand}</pre>
                  <div style={{ ...muted, fontSize: '0.76rem', marginTop: '0.4rem' }}>The approver replaces each part in angle brackets with the signed grant file they kept for that certificate, reads what the tool shows, and signs. Then upload <span style={mono}>emergency.signed.json</span> here. To revoke the old certificates afterwards, use Revocations.</div>
                </>
              )}
            </div>
          )}

          {emergencies.length === 0 ? (
            <div style={{ ...card(), ...muted }}>No emergency orders yet.</div>
          ) : emergencies.map(o => {
            const open = o.jobs.filter(j => j.inProgress && j.state !== 'NEEDS_ATTENTION').length;
            const stuck = o.jobs.filter(j => ['NEEDS_ATTENTION', 'FAILED', 'ROLLED_BACK'].includes(j.state)).length;
            const done = o.jobs.filter(j => j.state === 'CLOSED').length;
            const s = stuck ? { label: 'Needs attention', color: RED } : open ? { label: 'In progress', color: CYAN }
              : done === o.jobs.length && done > 0 ? { label: 'Done', color: GREEN } : { label: 'Ended', color: GREY };
            return (
              <div key={o.id} style={{ ...card(), marginBottom: '0.6rem', borderLeft: `3px solid ${s.color}` }}>
                <div style={{ display: 'flex', gap: '0.8rem', alignItems: 'center', flexWrap: 'wrap' }}>
                  <span style={{ flex: '1 1 300px', minWidth: 0 }}>
                    <span style={{ fontWeight: 700, color: '#0f172a' }}>{EMERGENCY_REASON[o.reason] || o.reason}</span>
                    <span style={{ display: 'block', fontSize: '0.74rem', ...muted }}>
                      Uploaded by {o.createdBy} · {when(o.createdAt)} · {plural(o.bindingCount, 'certificate')}{o.useBackupCa ? ' · from the backup certificate authority' : ''}
                    </span>
                    <span style={{ display: 'block', ...mono, ...muted }}>{o.id}</span>
                  </span>
                  <span style={{ fontSize: '0.78rem' }}>{done} of {o.jobs.length} replaced{stuck ? `, ${stuck} stopped` : ''}</span>
                  <Chip {...s} />
                </div>
                <div style={{ marginTop: '0.5rem', borderTop: '1px solid #e2e8f0' }}>
                  {o.jobs.map(j => {
                    const js = JOB[j.state] || { label: j.state, color: GREY };
                    return (
                      <div key={j.id} style={{ display: 'flex', gap: '0.8rem', alignItems: 'baseline', flexWrap: 'wrap', padding: '0.35rem 0', borderBottom: '1px solid #f1f5f9', fontSize: '0.78rem' }}>
                        <span style={{ flex: '1 1 200px', minWidth: 0, fontWeight: 600, color: '#0f172a', overflowWrap: 'anywhere' }}>{bindingById.get(j.bindingId)?.label || j.bindingId}</span>
                        <span style={{ flex: '2 1 260px', minWidth: 0, overflowWrap: 'anywhere' }}>
                          {j.state === 'CLOSED' && j.certificate ? `New certificate installed. It ends ${day(j.certificate.notAfter)}.`
                            : j.state === 'CANCELLED' ? `Cancelled ${when(j.closedAt)}. The certificate was not replaced by this order.`
                            : j.errorMessage ? <span style={{ color: j.state === 'RETRY_WAIT' ? AMBER : '#b91c1c' }}>{sentence(j.errorMessage)}</span>
                            : j.inProgress ? 'In progress.' : ''}
                        </span>
                        <Chip {...js} />
                      </div>
                    );
                  })}
                </div>
                {stuck > 0 && <div style={{ fontSize: '0.76rem', marginTop: '0.4rem', color: '#b91c1c' }}>Open Renewals to see each stopped renewal and to close it once the web server has been checked.</div>}
              </div>
            );
          })}
        </>
      )}

      {/* REVOCATIONS */}
      {section === 'revocations' && (
        <>
          <div style={{ ...card(), ...muted, marginBottom: '0.8rem' }}>
            Revoking a certificate tells the certificate authority that it must no longer be trusted. It cannot be undone. Only your approver can order it, with <span style={mono}>quarkshield-approver sign-revocation</span>. The runner checks the signed order before it asks the certificate authority.
          </div>
          {mayAdd && (
            <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap', marginBottom: '0.8rem' }}>
              <button style={button} onClick={() => toggleForm('revocation')} aria-expanded={form === 'revocation'}><Upload size={13} /> Upload a signed revocation order</button>
            </div>
          )}
          {form === 'revocation' && (
            <form style={{ ...card(), marginBottom: '0.8rem' }} onSubmit={e => {
              e.preventDefault();
              const order = parseSigned();
              if (order) act('The revocation order was accepted. The runner carries it out the next time it asks for work.',
                () => call('POST', '/revocations', certText.trim() ? { order, certificate_pem: certText } : { order }), () => { setForm(null); setSignedText(''); setCertText(''); });
            }}>
              <div style={{ fontWeight: 700, color: '#0f172a' }}>Upload a signed revocation order</div>
              <div style={{ ...muted, marginBottom: '0.5rem' }}>The console checks the signature and stores the order. It cannot write or change one.</div>
              <input type="file" accept=".json,application/json" aria-label="Signed revocation order file" onChange={e => readJsonFile(e.target.files?.[0], setSignedText)} style={{ marginBottom: '0.5rem', color: GREY }} />
              <textarea required rows={5} value={signedText} onChange={e => setSignedText(e.target.value)} aria-label="Signed revocation order" placeholder="Or paste the contents of revocation.signed.json" style={{ ...field, ...mono }} />
              <label style={{ display: 'block', marginTop: '0.6rem' }}>The certificate, in PEM form (optional)
                <textarea rows={4} value={certText} onChange={e => setCertText(e.target.value)} placeholder="-----BEGIN CERTIFICATE-----" style={{ ...field, ...mono }} />
              </label>
              <div style={{ ...muted, fontSize: '0.76rem' }}>Leave this empty when QuarkShield issued or installed the certificate for this binding. Otherwise paste the certificate the order names.</div>
              <button type="submit" style={{ ...primary, marginTop: '0.5rem' }} disabled={busy}><Upload size={13} /> Upload</button>
            </form>
          )}
          {revocations.length === 200 && <div style={{ color: AMBER, marginBottom: '0.6rem' }}>Showing the newest 200 revocation orders.</div>}
          {revocations.length === 0 ? (
            <div style={{ ...card(), ...muted }}>No revocation orders yet.</div>
          ) : revocations.map(r => {
            const k = r.state === 'REQUESTED' ? r.confirmation : null;
            const s = (k && CONFIRMATION[k.state]) || REVOCATION[r.state] || { label: r.state, color: GREY };
            const b = bindingById.get(r.bindingId);
            return (
              <div key={r.id} style={{ ...card(), marginBottom: '0.45rem', borderLeft: `3px solid ${s.color}`, display: 'flex', gap: '0.8rem', alignItems: 'center', flexWrap: 'wrap', padding: '0.6rem 0.8rem' }}>
                <span style={{ flex: '1 1 220px', minWidth: 0 }}>
                  <span style={{ fontWeight: 700, color: '#0f172a', overflowWrap: 'anywhere' }}>{b?.label || r.bindingId}</span>
                  <span style={{ display: 'block', fontSize: '0.74rem', ...muted }}>Uploaded by {r.createdBy} · {when(r.createdAt)}</span>
                </span>
                <span style={{ flex: '2 1 260px', minWidth: 0, fontSize: '0.78rem', overflowWrap: 'anywhere' }}>
                  {REASON[r.reason] || r.reason}.{r.revokeInUse ? ' The order covers the certificate in service.' : ''}{' '}
                  {r.state === 'QUEUED' ? (r.retryAt ? `Attempt ${r.attempts} did not finish. The next try is after ${when(r.retryAt)}.` : `Waiting. The order ends ${when(r.expiresAt)}.`)
                    : r.state === 'REQUESTED' ? (r.alreadyRevoked ? `The certificate authority said it was already revoked. Recorded ${when(r.closedAt)}.` : `The certificate authority accepted the revocation ${when(r.closedAt)}.`)
                    : r.state === 'CANCELLED' ? `Withdrawn ${when(r.closedAt)}. The certificate was not revoked.` : `Ended ${when(r.closedAt)}. The certificate was not revoked by this order.`}
                  {r.errorMessage && r.state !== 'REQUESTED' && <span style={{ display: 'block', color: r.state === 'QUEUED' ? AMBER : '#b91c1c' }}>{sentence(r.errorMessage)}</span>}
                  {k && (
                    <span style={{ display: 'block', color: k.state === 'UNCONFIRMED' ? '#b45309' : undefined }}>
                      {k.state === 'CONFIRMED' ? `Confirmed ${when(k.closedAt)}: the certificate authority's revocation list shows it as revoked on ${when(k.revokedAt)}.`
                        : k.state === 'PENDING' ? (k.checks === 0 ? `Not confirmed yet. The runner first looks in the certificate authority's revocation list after ${when(k.nextCheckAt)}.`
                          : `Not confirmed yet. The runner has looked ${k.checks} ${k.checks === 1 ? 'time' : 'times'}, last ${when(k.checkedAt)}, and looks again after ${when(k.nextCheckAt)}.`)
                        : k.state === 'NOT_PUBLISHED' ? 'This cannot be confirmed here: the certificate names no revocation list to look in.'
                        : k.state === 'EXPIRED' ? 'The certificate expired before the revocation was seen in a published list. Expired certificates are left out of such lists.'
                        : `Not confirmed: after ${k.checks} ${k.checks === 1 ? 'look' : 'looks'} the revocation was not seen in the certificate authority's revocation list. Check with the certificate authority.`}
                      {k.message && (k.state === 'PENDING' ? k.checks > 0 : k.state === 'UNCONFIRMED') && <span style={{ display: 'block', ...muted }}>Last answer: {sentence(k.message)}</span>}
                      {k.source && k.state !== 'NOT_PUBLISHED' && <span style={{ display: 'block', ...mono, ...muted, overflowWrap: 'anywhere' }}>List {k.source}</span>}
                    </span>
                  )}
                  <span style={{ display: 'block', ...mono, ...muted }}>Serial {r.serial} · SHA-256 {r.fingerprintSha256}</span>
                </span>
                <span style={{ flex: '0 0 auto', display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
                  <Chip {...s} />
                  {canManage && r.state === 'QUEUED' && (
                    <ConfirmButton label="Withdraw" confirm="Withdraw this order" busy={busy}
                      onConfirm={() => act('The order was withdrawn. The certificate was not revoked.', () => call('POST', `/revocations/${r.id}/cancel`))} />
                  )}
                </span>
              </div>
            );
          })}
        </>
      )}

      {/* DEVICES */}
      {section === 'devices' && (
        <>
          <div style={{ ...muted, marginBottom: '0.7rem' }}>
            A helper runs on the web server and holds the private key. A runner talks to the certificate authority and never sees a private key. Each needs a code from here and an enrollment signed by your approver.
          </div>
          {mayAdd && <button style={{ ...button, marginBottom: '0.8rem' }} onClick={() => toggleForm('code')} aria-expanded={form === 'code'}><Plus size={13} /> Create an enrollment code</button>}
          {form === 'code' && (
            <form style={{ ...card(), marginBottom: '0.8rem' }} onSubmit={e => {
              e.preventDefault();
              act(`Enrollment code created for ${codeHost.trim()}.`, () => call('POST', '/enroll-codes', { role: codeRole, host: codeHost.trim() }), r => { setCode(r); setForm(null); setCodeHost(''); });
            }}>
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: '0.7rem', alignItems: 'end' }}>
                <label>Role
                  <select value={codeRole} onChange={e => setCodeRole(e.target.value as 'helper' | 'runner')} style={field}>
                    <option value="helper">Helper (web server)</option>
                    <option value="runner">Runner (talks to the CA)</option>
                  </select>
                </label>
                <label>Host name of the device
                  <input required maxLength={253} pattern="[A-Za-z0-9][A-Za-z0-9._\-]*" title="Letters, digits, dots, dashes and underscores" value={codeHost} onChange={e => setCodeHost(e.target.value)} placeholder="web04" style={field} />
                </label>
                <button type="submit" style={primary} disabled={busy}>Create code</button>
              </div>
            </form>
          )}
          {code && (
            <div style={{ ...card('#f0f9ff'), marginBottom: '0.8rem' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', gap: '0.75rem', flexWrap: 'wrap', alignItems: 'center' }}>
                <span style={{ fontWeight: 700, color: '#0f172a' }}>Enrollment code for {code.role} "{code.host}"</span>
                <span style={{ display: 'inline-flex', gap: 6 }}>
                  <Copyable text={code.code} label="Copy the enrollment code" />
                  <button type="button" style={{ ...button, padding: '0.25rem 0.55rem', fontSize: '0.74rem' }} onClick={() => setCode(null)}>Close</button>
                </span>
              </div>
              <div style={{ ...mono, color: '#0f172a', margin: '0.4rem 0' }}>{code.code}</div>
              <div style={muted}>Copy it now: it is shown once. It works once, until {when(code.expiresAt)}, and only together with an enrollment your approver signs for this host and role.</div>
            </div>
          )}
          {devices.length === 0 ? <div style={{ ...card(), ...muted }}>No devices enrolled yet.</div> : devices.map(d => (
            <div key={d.id} style={{ ...card(), marginBottom: '0.45rem', borderLeft: `3px solid ${d.status === 'active' ? GREEN : GREY}`, display: 'flex', gap: '0.8rem', alignItems: 'center', flexWrap: 'wrap', padding: '0.6rem 0.8rem' }}>
              <Server size={15} color="#64748b" />
              <span style={{ flex: '1 1 200px', minWidth: 0 }}>
                <span style={{ fontWeight: 700, color: '#0f172a', overflowWrap: 'anywhere' }}>{d.host}</span>
                <span style={{ display: 'block', fontSize: '0.74rem', ...muted }}>
                  {d.role === 'helper' ? 'Helper' : 'Runner'} · {d.status === 'active' ? `last seen ${ago(d.lastSeenAt)}` : `revoked ${day(d.revokedAt)}${d.revokedBy ? ` by ${d.revokedBy}` : ''}`}
                  {d.role === 'helper' && ` · ${plural(bindings.filter(b => b.deviceId === d.id).length, 'certificate')}`}
                </span>
              </span>
              <span style={{ flex: '2 1 240px', minWidth: 0, fontSize: '0.74rem', ...muted }}>
                Key thumbprint <span style={{ ...mono, display: 'block', color: '#334155' }}>{d.keySha256}</span>
              </span>
              <span style={{ flex: '0 0 auto', display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
                <Chip label={d.status === 'active' ? 'Active' : 'Revoked'} color={d.status === 'active' ? GREEN : GREY} />
                {canManage && d.status === 'active' && (
                  <ConfirmButton label="Revoke" confirm={`Revoke ${d.host} for good`} busy={busy}
                    onConfirm={() => act(`${d.host} was revoked. It can no longer sign in. To use the host again, create a new device key and enroll it.`, () => call('POST', `/devices/${d.id}/revoke`))} />
                )}
              </span>
            </div>
          ))}
        </>
      )}

      {/* APPROVER KEYS */}
      {section === 'keys' && (
        <>
          <div style={{ ...muted, marginBottom: '0.7rem' }}>
            The approver key signs every enrollment and every grant. Its private half stays with your approver and never reaches QuarkShield. Up to {data.maxKeys} keys can be active.
          </div>
          {mayAdd && activeKeys < data.maxKeys && <button style={{ ...button, marginBottom: '0.8rem' }} onClick={() => toggleForm('key')} aria-expanded={form === 'key'}><Plus size={13} /> Register an approver key</button>}
          {form === 'key' && (
            <form style={{ ...card(), marginBottom: '0.8rem' }} onSubmit={e => {
              e.preventDefault();
              const statement = parseSigned();
              if (statement) act('The approver key is registered.', () => call('POST', '/approver-keys', { statement }), () => { setForm(null); setSignedText(''); });
            }}>
              <div style={{ fontWeight: 700, color: '#0f172a' }}>Register an approver key</div>
              <div style={{ ...muted, marginBottom: '0.5rem' }}>The approver writes this statement with <span style={mono}>quarkshield-approver register --tenant {tenant}</span>. It holds the public key only, and must be less than 7 days old.</div>
              <input type="file" accept=".json,application/json" aria-label="Approver key statement file" onChange={e => readJsonFile(e.target.files?.[0], setSignedText)} style={{ marginBottom: '0.5rem', color: GREY }} />
              <textarea required rows={5} value={signedText} onChange={e => setSignedText(e.target.value)} aria-label="Approver key statement" placeholder="Or paste the statement" style={{ ...field, ...mono }} />
              <button type="submit" style={{ ...primary, marginTop: '0.5rem' }} disabled={busy}><ShieldCheck size={13} /> Register</button>
            </form>
          )}
          {keys.length === 0 ? <div style={{ ...card(), ...muted }}>No approver key registered yet. This is the first step: nothing else can be enrolled or granted without one.</div> : keys.map(k => (
            <div key={k.keyId} style={{ ...card(), marginBottom: '0.45rem', borderLeft: `3px solid ${k.status === 'active' ? GREEN : GREY}`, display: 'flex', gap: '0.8rem', alignItems: 'center', flexWrap: 'wrap', padding: '0.6rem 0.8rem' }}>
              <KeyRound size={15} color="#64748b" />
              <span style={{ flex: '1 1 200px', minWidth: 0 }}>
                <span style={{ fontWeight: 700, color: '#0f172a', overflowWrap: 'anywhere' }}>{k.label || 'Approver key'}</span>
                <span style={{ display: 'block', fontSize: '0.74rem', ...muted }}>
                  Registered {day(k.createdAt)} by {k.registeredBy}{k.status === 'revoked' ? ` · revoked ${day(k.revokedAt)}${k.revokedBy ? ` by ${k.revokedBy}` : ''}` : ''}
                </span>
              </span>
              <span style={{ flex: '2 1 240px', minWidth: 0, fontSize: '0.74rem', ...muted }}>
                Key ID <span style={{ ...mono, display: 'block', color: '#334155' }}>{k.keyId}</span>
              </span>
              <span style={{ flex: '0 0 auto', display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
                <Chip label={k.status === 'active' ? 'Active' : 'Revoked'} color={k.status === 'active' ? GREEN : GREY} />
                {canManage && k.status === 'active' && (
                  <ConfirmButton label="Revoke" confirm="Revoke this key for good" busy={busy}
                    onConfirm={() => act('The approver key was revoked. The console accepts nothing more signed with it, and it cannot be registered again. Devices that pinned it keep trusting it until they are enrolled again.', () => call('DELETE', `/approver-keys/${k.keyId}`))} />
                )}
              </span>
            </div>
          ))}
        </>
      )}
    </div>
  );
};

export default CertAutomation;
