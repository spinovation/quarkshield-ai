import React, { useEffect, useRef, useState } from 'react';

/**
 * The CLM license of one client, in the platform admin's license table.
 *
 * ClmLicenseToggle: the Enabled / Disabled switch in the Cert Automation column.
 * ClmLicenseDetailsButton: the button under Actions that opens the details.
 * ClmLicenseDialog: plan, limits, end date, and suspend, resume or withdraw.
 *
 * The server decides everything. This only sends what the administrator chose.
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
  none: 'Not licensed', active: 'Enabled', expired: 'Ended', suspended: 'Disabled', revoked: 'Withdrawn',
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

const clmUrl = (tenantName: string) => `/api/admin/clients/${encodeURIComponent(tenantName)}/clm-license`;

const post = async (url: string, method: string, body: unknown): Promise<{ ok: boolean; data: any; status: number }> => {
  const res = await fetch(url, { method, headers: authHeaders(), body: JSON.stringify(body) });
  const data = await res.json().catch(() => ({}));
  return { ok: res.ok, data, status: res.status };
};

interface ToggleProps {
  tenantName: string;
  license?: ClmLicenseView;
  onChanged: (l: ClmLicenseView) => void;
  /** Called when one click is not enough: the license ended or was withdrawn. */
  onNeedDetails: () => void;
}

/**
 * Enabled / Disabled, like the Threat Model and QSG switches.
 * Enabling a client that never had a license grants a pilot license with the usual
 * values. Disabling suspends the license; enabling again resumes it unchanged.
 */
export const ClmLicenseToggle: React.FC<ToggleProps> = ({ tenantName, license, onChanged, onNeedDetails }) => {
  const state = license?.state || 'none';
  const enabled = state === 'active';
  const [busy, setBusy] = useState(false);

  const click = async (e: React.MouseEvent) => {
    e.stopPropagation();
    if (busy) return;
    // A license that ended or was withdrawn needs a new end date, so show the details.
    if (state === 'expired' || state === 'revoked') { onNeedDetails(); return; }
    setBusy(true);
    try {
      const r = enabled
        ? await post(`${clmUrl(tenantName)}/suspend`, 'POST', { reason: 'Disabled in the License Panel' })
        : state === 'suspended'
          ? await post(`${clmUrl(tenantName)}/resume`, 'POST', { reason: 'Enabled in the License Panel' })
          : await post(clmUrl(tenantName), 'PUT', { plan: 'pilot' });
      if (r.ok) onChanged(r.data as ClmLicenseView);
      else alert(r.data?.error || `Certificate automation was not changed (the server answered ${r.status}).`);
    } catch (err: any) {
      alert(`Certificate automation was not changed: ${err?.message || 'the server could not be reached'}.`);
    } finally {
      setBusy(false);
    }
  };

  const note = state === 'expired' ? 'License ended' : state === 'revoked' ? 'License withdrawn' : '';
  return (
    <div style={{ display: 'inline-flex', flexDirection: 'column', alignItems: 'center', gap: '0.25rem' }}>
      <button
        onClick={click}
        disabled={busy}
        title={
          enabled ? 'Certificate automation is ENABLED for this client. Click to disable.'
            : state === 'none' ? 'Click to enable certificate automation with a pilot license.'
            : state === 'suspended' ? 'Certificate automation is disabled. Click to enable it again.'
            : 'The license ended or was withdrawn. Click to set a new end date.'
        }
        style={{
          background: enabled ? 'rgba(34, 197, 94, 0.15)' : 'rgba(255, 255, 255, 0.05)',
          border: enabled ? '1px solid rgba(34, 197, 94, 0.4)' : '1px solid var(--border-normal)',
          color: enabled ? '#4ade80' : 'var(--text-secondary)',
          borderRadius: '999px', padding: '0.25rem 0.6rem', fontSize: '0.72rem', fontWeight: 600,
          cursor: busy ? 'wait' : 'pointer', display: 'inline-flex', alignItems: 'center', gap: '0.35rem',
        }}
      >
        <span style={{ width: '7px', height: '7px', borderRadius: '50%', background: enabled ? '#4ade80' : 'var(--text-muted)' }} />
        {busy ? '…' : enabled ? 'Enabled' : 'Disabled'}
      </button>
      {note && <span style={{ fontSize: '0.66rem', color: STATE_COLOR[state], whiteSpace: 'nowrap' }}>{note}</span>}
    </div>
  );
};

/** Under Actions: opens the license details. Shown for every client, licensed or not. */
export const ClmLicenseDetailsButton: React.FC<{ license?: ClmLicenseView; onOpen: () => void }> = ({ license, onOpen }) => {
  const has = !!license && license.state !== 'none';
  return (
    <button
      onClick={(e) => { e.stopPropagation(); onOpen(); }}
      title="Certificate automation license: plan, limits, end date"
      style={{
        background: 'rgba(255, 255, 255, 0.05)', border: '1px solid var(--border-normal)', color: 'var(--text-secondary)',
        borderRadius: '4px', padding: '0.3rem 0.65rem', fontSize: '0.75rem', fontWeight: 500, cursor: 'pointer',
        display: 'inline-flex', flexDirection: 'column', alignItems: 'flex-end', gap: '0.1rem', whiteSpace: 'nowrap',
      }}
    >
      <span>Cert Automation details</span>
      {has && (
        <>
          <span style={{ fontSize: '0.66rem', color: 'var(--text-muted)' }}>
            {license!.plan === 'production' ? 'Production' : 'Pilot'} · {license!.usage ? `${license!.usage.bindings} of ` : ''}{license!.maxBindings} bindings
          </span>
          <span style={{ fontSize: '0.66rem', color: license!.state === 'active' ? 'var(--text-muted)' : STATE_COLOR[license!.state] }}>
            {license!.state === 'active' ? `ends ${dateOnly(license!.expiresAt)}` : STATE_LABEL[license!.state]}
          </span>
        </>
      )}
    </button>
  );
};

interface DialogProps {
  tenantName: string;
  license?: ClmLicenseView;
  defaults?: ClmPlanDefaults;
  onChanged: (l: ClmLicenseView) => void;
  onClose: () => void;
}

/** Rendered only while open. The caller returns focus to the button that opened it. */
export const ClmLicenseDialog: React.FC<DialogProps> = ({ tenantName, license, defaults, onChanged, onClose }) => {
  const d = defaults || FALLBACK_DEFAULTS;
  const state = license?.state || 'none';
  const has = !!license && state !== 'none';
  const p0 = license?.plan || 'pilot';
  const stillRuns = has && !!license!.expiresAt && new Date(license!.expiresAt).getTime() > Date.now();
  const [plan, setPlan] = useState<'pilot' | 'production'>(p0);
  const [maxBindings, setMaxBindings] = useState(String(has ? license!.maxBindings : d[p0].maxBindings));
  const [maxDevices, setMaxDevices] = useState(String(has ? license!.maxDevices : d[p0].maxDevices));
  const [expiresAt, setExpiresAt] = useState(stillRuns ? dateOnly(license!.expiresAt) : daysFromNow(d[p0].days));
  const [note, setNote] = useState(license?.note || '');
  const [reason, setReason] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const firstRef = useRef<HTMLSelectElement>(null);
  const close = () => { if (!busy) onClose(); };

  useEffect(() => {
    firstRef.current?.focus();
  }, []);
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') close(); };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [busy]);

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
      onClose();
    } catch (e: any) {
      setError(`The license was not saved: ${e?.message || 'the server could not be reached'}.`);
    } finally {
      setBusy(false);
    }
  };

  const base = clmUrl(tenantName);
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
                ? <>Status: <strong style={{ color }}>{STATE_LABEL[state]}</strong>{u ? `. In use: ${u.bindings} ${u.bindings === 1 ? 'binding' : 'bindings'}, ${u.devices} ${u.devices === 1 ? 'device' : 'devices'}.` : '.'}</>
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
                  Reason for disabling, enabling again or withdrawing (the customer sees it in its audit log)
                </label>
                <input id={`${title}-r`} type="text" maxLength={300} value={reason} onChange={(e) => setReason(e.target.value)} style={field} disabled={busy} />
                <p style={{ margin: '0.5rem 0 0.6rem', color: 'var(--text-muted)', fontSize: '0.74rem' }}>
                  A disabled or withdrawn license blocks new devices, bindings, grants and renewals. A renewal that already started is allowed to finish, and the customer can still read its records.
                </p>
                <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
                  {state === 'suspended'
                    ? <button type="button" onClick={() => act('resume')} disabled={busy} style={btn('rgba(34, 197, 94, 0.5)', busy)}>Enable again</button>
                    : state === 'active' && <button type="button" onClick={() => act('suspend')} disabled={busy} style={btn('rgba(251, 191, 36, 0.5)', busy)}>Disable</button>}
                  <button type="button" onClick={() => act('revoke')} disabled={busy} style={btn('rgba(248, 113, 113, 0.5)', busy)}>Withdraw license</button>
                </div>
              </div>
            )}
          </div>
        </div>
  );
};
