import React, { useEffect, useRef, useState } from 'react';

/**
 * The CLM license of one client, in the platform admin's license table: a status button
 * and the dialog that grants, changes, suspends, resumes or withdraws it.
 *
 * The server decides everything. This only sends what the administrator typed.
 */

export interface ClmLicenseView {
  tenant: string;
  state: 'none' | 'active' | 'expired' | 'suspended' | 'revoked';
  plan: 'pilot' | 'production' | null;
  maxBindings: number;
  maxDevices: number;
  expiresAt: string | null;
  note: string;
  updatedBy: string | null;
  updatedAt: string | null;
  usage?: { bindings: number; devices: number; pendingCodes: number };
}

export type ClmPlanDefaults = Record<'pilot' | 'production', { maxBindings: number; maxDevices: number; days: number }>;

const FALLBACK_DEFAULTS: ClmPlanDefaults = {
  pilot: { maxBindings: 5, maxDevices: 6, days: 90 },
  production: { maxBindings: 50, maxDevices: 20, days: 365 },
};

const STATE_LABEL: Record<ClmLicenseView['state'], string> = {
  none: 'Not licensed', active: 'Active', expired: 'Ended', suspended: 'Suspended', revoked: 'Withdrawn',
};
const STATE_COLOR: Record<ClmLicenseView['state'], string> = {
  none: 'var(--text-muted)', active: '#4ade80', expired: '#fbbf24', suspended: '#fbbf24', revoked: '#f87171',
};

const authHeaders = (): Record<string, string> => {
  const token = sessionStorage.getItem('quarkshield_token') || localStorage.getItem('quarkshield_token');
  return { 'Content-Type': 'application/json', ...(token ? { Authorization: `Bearer ${token}` } : {}) };
};

const dateOnly = (iso: string | null) => (iso ? new Date(iso).toISOString().slice(0, 10) : '');
const daysFromNow = (days: number) => new Date(Date.now() + days * 24 * 3600 * 1000).toISOString().slice(0, 10);

const field: React.CSSProperties = {
  width: '100%', boxSizing: 'border-box', background: 'rgba(255,255,255,0.05)', border: '1px solid var(--border-normal)',
  color: 'var(--text-primary)', borderRadius: '6px', padding: '0.45rem 0.6rem', fontSize: '0.85rem',
};
const label: React.CSSProperties = { display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '0.25rem' };
const btn = (color: string, busy: boolean): React.CSSProperties => ({
  background: 'rgba(255,255,255,0.06)', border: `1px solid ${color}`, color, borderRadius: '6px',
  padding: '0.4rem 0.9rem', fontSize: '0.8rem', fontWeight: 600, cursor: busy ? 'wait' : 'pointer',
});

interface Props {
  tenantName: string;
  license?: ClmLicenseView;
  defaults?: ClmPlanDefaults;
  onChanged: (l: ClmLicenseView) => void;
}

export const ClmLicenseCell: React.FC<Props> = ({ tenantName, license, defaults, onChanged }) => {
  const d = defaults || FALLBACK_DEFAULTS;
  const state = license?.state || 'none';
  const has = !!license && state !== 'none';
  const [open, setOpen] = useState(false);
  const [plan, setPlan] = useState<'pilot' | 'production'>('pilot');
  const [maxBindings, setMaxBindings] = useState('');
  const [maxDevices, setMaxDevices] = useState('');
  const [expiresAt, setExpiresAt] = useState('');
  const [note, setNote] = useState('');
  const [reason, setReason] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const openerRef = useRef<HTMLButtonElement>(null);
  const firstRef = useRef<HTMLSelectElement>(null);

  const show = () => {
    const p = license?.plan || 'pilot';
    setPlan(p);
    setMaxBindings(String(has ? license!.maxBindings : d[p].maxBindings));
    setMaxDevices(String(has ? license!.maxDevices : d[p].maxDevices));
    const stillRuns = has && license!.expiresAt && new Date(license!.expiresAt).getTime() > Date.now();
    setExpiresAt(stillRuns ? dateOnly(license!.expiresAt) : daysFromNow(d[p].days));
    setNote(license?.note || '');
    setReason('');
    setError('');
    setOpen(true);
  };
  const close = () => { if (!busy) { setOpen(false); openerRef.current?.focus(); } };

  useEffect(() => {
    if (!open) return;
    firstRef.current?.focus();
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') close(); };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, busy]);

  // Choosing another plan fills in that plan's usual values; they stay editable.
  const choosePlan = (p: 'pilot' | 'production') => {
    setPlan(p);
    if (!has || license!.plan !== p) {
      setMaxBindings(String(d[p].maxBindings));
      setMaxDevices(String(d[p].maxDevices));
      setExpiresAt(daysFromNow(d[p].days));
    }
  };

  const send = async (url: string, method: string, body: unknown) => {
    setBusy(true);
    setError('');
    try {
      const res = await fetch(url, { method, headers: authHeaders(), body: JSON.stringify(body) });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) { setError(data?.error || `The server answered ${res.status}.`); return; }
      onChanged(data as ClmLicenseView);
      setOpen(false);
      openerRef.current?.focus();
    } catch (e: any) {
      setError(`The license was not saved: ${e?.message || 'the server could not be reached'}.`);
    } finally {
      setBusy(false);
    }
  };

  const base = `/api/admin/clients/${encodeURIComponent(tenantName)}/clm-license`;
  const save = (e: React.FormEvent) => {
    e.preventDefault();
    const b = Number(maxBindings), dv = Number(maxDevices);
    if (!Number.isInteger(b) || b < 1) { setError('Enter the number of bindings as a whole number, 1 or more.'); return; }
    if (!Number.isInteger(dv) || dv < 1) { setError('Enter the number of devices as a whole number, 1 or more.'); return; }
    if (!expiresAt) { setError('Choose the date the license ends.'); return; }
    send(base, 'PUT', { plan, maxBindings: b, maxDevices: dv, expiresAt, note });
  };
  const act = (action: 'suspend' | 'resume' | 'revoke') => {
    if (reason.trim().length < 3) { setError('Give a reason first. The customer sees it in its audit log.'); return; }
    send(`${base}/${action}`, 'POST', { reason: reason.trim() });
  };

  const color = STATE_COLOR[state];
  const u = license?.usage;
  const title = `clm-license-title-${tenantName.replace(/[^a-zA-Z0-9]/g, '_')}`;

  return (
    <>
      <div style={{ display: 'inline-flex', flexDirection: 'column', alignItems: 'center', gap: '0.2rem' }}>
        <button
          ref={openerRef}
          onClick={(e) => { e.stopPropagation(); show(); }}
          title={has ? 'Change, suspend or withdraw the certificate automation license' : 'Grant a certificate automation license'}
          style={{
            background: state === 'active' ? 'rgba(34, 197, 94, 0.15)' : 'rgba(255, 255, 255, 0.05)',
            border: `1px solid ${state === 'none' ? 'var(--border-normal)' : color}`,
            color: state === 'none' ? 'var(--text-secondary)' : color,
            borderRadius: '999px', padding: '0.25rem 0.6rem', fontSize: '0.72rem', fontWeight: 600,
            cursor: 'pointer', display: 'inline-flex', alignItems: 'center', gap: '0.35rem', whiteSpace: 'nowrap',
          }}
        >
          <span style={{ width: '7px', height: '7px', borderRadius: '50%', background: color }} />
          {STATE_LABEL[state]}{has && license!.plan ? ` · ${license!.plan === 'pilot' ? 'Pilot' : 'Production'}` : ''}
        </button>
        {has && (
          <span style={{ fontSize: '0.66rem', color: 'var(--text-muted)', whiteSpace: 'nowrap' }}>
            {u ? `${u.bindings}/${license!.maxBindings} bindings · ` : ''}ends {dateOnly(license!.expiresAt)}
          </span>
        )}
      </div>

      {open && (
        <div
          onClick={(e) => { e.stopPropagation(); close(); }}
          style={{ position: 'fixed', inset: 0, background: 'rgba(0,0,0,0.6)', display: 'flex', alignItems: 'center', justifyContent: 'center', zIndex: 1000, padding: '1rem' }}
        >
          <div
            role="dialog" aria-modal="true" aria-labelledby={title}
            onClick={(e) => e.stopPropagation()}
            style={{
              background: 'var(--bg-elevated, #0f172a)', border: '1px solid var(--border-normal)', borderRadius: '10px',
              padding: '1.5rem', maxWidth: '520px', width: '100%', maxHeight: '90vh', overflowY: 'auto',
              boxShadow: '0 10px 40px rgba(0,0,0,0.5)', textAlign: 'left',
            }}
          >
            <h3 id={title} style={{ margin: '0 0 0.35rem', color: 'var(--text-primary)', fontSize: '1.05rem' }}>
              Certificate automation license for {tenantName}
            </h3>
            <p style={{ margin: '0 0 1rem', color: 'var(--text-secondary)', fontSize: '0.8rem' }}>
              {has
                ? <>Status: <strong style={{ color }}>{STATE_LABEL[state]}</strong>{u ? `. In use: ${u.bindings} bindings, ${u.devices} devices.` : '.'}</>
                : 'This client has no license yet. A license lets its administrators set up approver keys, devices and renewals.'}
            </p>

            <form onSubmit={save}>
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0.75rem' }}>
                <div style={{ gridColumn: '1 / -1' }}>
                  <label style={label} htmlFor={`${title}-plan`}>Plan</label>
                  <select id={`${title}-plan`} ref={firstRef} value={plan} onChange={(e) => choosePlan(e.target.value as 'pilot' | 'production')} style={field} disabled={busy}>
                    <option value="pilot">Pilot</option>
                    <option value="production">Production</option>
                  </select>
                </div>
                <div>
                  <label style={label} htmlFor={`${title}-b`}>Bindings (certificates under automation)</label>
                  <input id={`${title}-b`} type="number" min={1} step={1} value={maxBindings} onChange={(e) => setMaxBindings(e.target.value)} style={field} disabled={busy} />
                </div>
                <div>
                  <label style={label} htmlFor={`${title}-d`}>Devices (helpers and runners)</label>
                  <input id={`${title}-d`} type="number" min={1} step={1} value={maxDevices} onChange={(e) => setMaxDevices(e.target.value)} style={field} disabled={busy} />
                </div>
                <div>
                  <label style={label} htmlFor={`${title}-e`}>Ends on (end of day, UTC)</label>
                  <input id={`${title}-e`} type="date" value={expiresAt} onChange={(e) => setExpiresAt(e.target.value)} style={field} disabled={busy} />
                </div>
                <div>
                  <label style={label} htmlFor={`${title}-n`}>Note (order number, contact)</label>
                  <input id={`${title}-n`} type="text" maxLength={500} value={note} onChange={(e) => setNote(e.target.value)} style={field} disabled={busy} />
                </div>
              </div>

              {error && <p role="alert" style={{ margin: '0.85rem 0 0', color: '#f87171', fontSize: '0.8rem' }}>{error}</p>}

              <div style={{ display: 'flex', gap: '0.5rem', justifyContent: 'flex-end', marginTop: '1rem' }}>
                <button type="button" onClick={close} disabled={busy} style={btn('var(--border-normal)', busy)}>
                  <span style={{ color: 'var(--text-secondary)' }}>Cancel</span>
                </button>
                <button type="submit" disabled={busy} style={{ ...btn('rgba(34, 197, 94, 0.5)', busy), color: '#4ade80', background: 'rgba(34, 197, 94, 0.15)' }}>
                  {busy ? 'Saving…' : !has ? 'Grant license' : state === 'active' ? 'Save changes' : 'Save and make active'}
                </button>
              </div>
            </form>

            {has && state !== 'revoked' && (
              <div style={{ marginTop: '1.25rem', paddingTop: '1rem', borderTop: '1px solid var(--border-normal)' }}>
                <label style={label} htmlFor={`${title}-r`}>
                  Reason for stopping or resuming (the customer sees it in its audit log)
                </label>
                <input id={`${title}-r`} type="text" maxLength={300} value={reason} onChange={(e) => setReason(e.target.value)} style={field} disabled={busy} />
                <p style={{ margin: '0.5rem 0 0.6rem', color: 'var(--text-muted)', fontSize: '0.74rem' }}>
                  A stopped license blocks new devices, bindings, grants and renewals. A renewal that already started is allowed to finish, and the customer can still read its records.
                </p>
                <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
                  {state === 'suspended'
                    ? <button type="button" onClick={() => act('resume')} disabled={busy} style={btn('rgba(34, 197, 94, 0.5)', busy)}>Resume license</button>
                    : state === 'active' && <button type="button" onClick={() => act('suspend')} disabled={busy} style={btn('rgba(251, 191, 36, 0.5)', busy)}>Suspend license</button>}
                  <button type="button" onClick={() => act('revoke')} disabled={busy} style={btn('rgba(248, 113, 113, 0.5)', busy)}>Withdraw license</button>
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </>
  );
};

export default ClmLicenseCell;
