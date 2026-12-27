import React, { useEffect, useState } from 'react';
import { ShieldCheck, ShieldAlert, Clock } from 'lucide-react';

/**
 * Tenant-admin control for the time-boxed "Support Access" window.
 * While active, a QuarkShield super-admin may view this tenant's component-level
 * SBOM for troubleshooting; otherwise they see only aggregate metrics. Every
 * super-admin access during the window is audit-logged.
 */
/**
 * `viewTenant` — set only when QuarkShield support is looking at this card through the
 * support mirror: it shows that tenant's window read-only (support can never open or
 * extend a window; only the tenant's own administrator can).
 */
export default function SupportAccessCard({ apiUrl = '', canManage = true, viewTenant }: { apiUrl?: string; canManage?: boolean; viewTenant?: string }) {
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [active, setActive] = useState(false);
  const [expiresAt, setExpiresAt] = useState<string | null>(null);
  const [grantedBy, setGrantedBy] = useState<string | null>(null);
  const [hours, setHours] = useState(24);
  const [reason, setReason] = useState('');
  const [error, setError] = useState<string | null>(null);

  const refresh = async () => {
    try {
      const qs = viewTenant ? `?tenant=${encodeURIComponent(viewTenant)}` : '';
      const r = await fetch(`${apiUrl}/api/support-access/status${qs}`, { credentials: 'include' });
      if (r.ok) {
        const d = await r.json();
        // A window is always time-boxed: only a boolean `active` WITH an expiry counts.
        // (A platform session used to get a list here, which rendered "ACTIVE · Expires —".)
        const exp = d.grant?.expires_at || null;
        setActive(d.active === true && !!exp);
        setExpiresAt(exp);
        setGrantedBy(d.grant?.granted_by || null);
      }
    } catch { /* ignore */ } finally {
      setLoading(false);
    }
  };

  useEffect(() => { refresh(); }, [viewTenant]);

  const grant = async () => {
    setBusy(true); setError(null);
    try {
      const r = await fetch(`${apiUrl}/api/support-access/grant`, {
        method: 'POST', credentials: 'include',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ durationHours: hours, reason: reason.trim() || undefined })
      });
      const d = await r.json();
      if (!r.ok || !d.success) throw new Error(d.error || 'Failed to enable support access.');
      await refresh();
    } catch (e: any) { setError(e.message || 'Failed to enable support access.'); }
    finally { setBusy(false); }
  };

  const revoke = async () => {
    setBusy(true); setError(null);
    try {
      const r = await fetch(`${apiUrl}/api/support-access/revoke`, { method: 'POST', credentials: 'include' });
      const d = await r.json();
      if (!r.ok || !d.success) throw new Error(d.error || 'Failed to revoke support access.');
      await refresh();
    } catch (e: any) { setError(e.message || 'Failed to revoke support access.'); }
    finally { setBusy(false); }
  };

  return (
    <div style={{
      background: active ? 'rgba(5, 150, 105, 0.054)' : 'transparent',
      border: `1px solid ${active ? 'rgba(5, 150, 105, 0.4)' : '#e2e8f0'}`,
      borderRadius: '12px', padding: '1.2rem 1.4rem'
    }}>
      <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem', marginBottom: '0.5rem' }}>
        {active ? <ShieldCheck size={18} color="#059669" /> : <ShieldAlert size={18} color="#475569" />}
        <h4 style={{ margin: 0, fontSize: '0.95rem', fontWeight: 700, color: '#0f172a' }}>QuarkShield Support Access</h4>
        <span style={{
          fontSize: '0.66rem', padding: '0.12rem 0.5rem', borderRadius: '10px', fontWeight: 700,
          background: active ? 'rgba(5, 150, 105, 0.16)' : '#e2e8f0',
          color: active ? '#059669' : '#475569'
        }}>{active ? 'ACTIVE' : 'OFF'}</span>
      </div>
      <p style={{ margin: '0 0 0.9rem', fontSize: '0.8rem', color: 'var(--text-muted, #475569)', lineHeight: 1.5, maxWidth: '640px' }}>
        By default QuarkShield support (super-admin) sees only aggregate metrics for your tenant — never your package
        names, versions, hosts or CVE detail. Enable a time-boxed window to let them view component-level data while
        troubleshooting. It auto-expires, you can revoke anytime, and every access is audit-logged.
      </p>

      {loading ? (
        <div style={{ fontSize: '0.8rem', color: '#475569' }}>Loading…</div>
      ) : active ? (
        <div style={{ display: 'flex', alignItems: 'center', gap: '1rem', flexWrap: 'wrap' }}>
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.4rem', fontSize: '0.82rem', color: '#0f172a' }}>
            <Clock size={14} /> Expires {expiresAt ? new Date(expiresAt).toLocaleString() : ''}
            {grantedBy ? ` · by ${grantedBy}` : ''}
          </span>
          {canManage && (
            <button onClick={revoke} disabled={busy} style={{
              background: 'rgba(220, 38, 38, 0.108)', border: '1px solid rgba(220, 38, 38, 0.4)', color: '#dc2626',
              padding: '0.4rem 0.9rem', borderRadius: '6px', fontSize: '0.8rem', fontWeight: 600,
              cursor: busy ? 'not-allowed' : 'pointer'
            }}>{busy ? 'Revoking…' : 'Revoke now'}</button>
          )}
        </div>
      ) : canManage ? (
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.7rem', flexWrap: 'wrap' }}>
          <select value={hours} onChange={e => setHours(Number(e.target.value))} style={{
            background: 'rgba(15, 23, 42, 0.024)', border: '1px solid #e2e8f0', color: '#0f172a',
            padding: '0.4rem 0.6rem', borderRadius: '6px', fontSize: '0.8rem'
          }}>
            <option value={24}>24 hours</option>
            <option value={48}>48 hours</option>
            <option value={72}>72 hours</option>
          </select>
          <input value={reason} onChange={e => setReason(e.target.value)} placeholder="Reason (optional, e.g. ticket #)" style={{
            background: 'rgba(15, 23, 42, 0.024)', border: '1px solid #e2e8f0', color: '#0f172a',
            padding: '0.4rem 0.7rem', borderRadius: '6px', fontSize: '0.8rem', flex: '1 1 240px', maxWidth: '360px'
          }} />
          <button onClick={grant} disabled={busy} style={{
            background: 'rgba(5, 150, 105, 0.135)', border: '1px solid rgba(5, 150, 105, 0.45)', color: '#059669',
            padding: '0.4rem 1rem', borderRadius: '6px', fontSize: '0.8rem', fontWeight: 600,
            cursor: busy ? 'not-allowed' : 'pointer'
          }}>{busy ? 'Enabling…' : 'Enable support access'}</button>
        </div>
      ) : (
        <div style={{ fontSize: '0.8rem', color: '#475569' }}>
          {viewTenant
            ? 'Not granted. Only this tenant\'s own administrator can enable support access — ask them to open a window from this card.'
            : 'Only a tenant administrator can enable support access.'}
        </div>
      )}

      {error && <div style={{ marginTop: '0.6rem', fontSize: '0.78rem', color: '#dc2626' }}>{error}</div>}
    </div>
  );
}
