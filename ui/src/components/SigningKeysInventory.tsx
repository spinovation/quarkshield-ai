import React, { useEffect, useState } from 'react';
import { KeyRound, AlertTriangle, ShieldCheck, ChevronRight, RefreshCw } from 'lucide-react';

/**
 * Internal Signing Keys inventory (axis #3, Phase 1 UI). Renders
 * GET /api/signing/inventory: every internal signing key across all discovery
 * sources, A1-graded, grouped by signing role, worst-first, with the per-key
 * forgery sentence. Fleet-scale consumer counts are Phase 3 (scopeNote says so).
 */

type FipsStatus = 'pq_approved' | 'approved' | 'acceptable' | 'restricted' | 'disallowed' | 'non_fips' | 'not_applicable' | 'unknown';

interface SigningKey {
  id: string; name: string; algorithm: string; keyBits: number | null;
  status: FipsStatus; pqSignature: boolean; role: string; confidence: string;
  rule_id: string; source: string | null; statusSeverity: number; forgery: string;
}
interface RoleGroup {
  role: string; label: string; count: number; worstStatus: FipsStatus;
  forgeableCount: number; keys: SigningKey[];
}
interface Inventory {
  scope: string; collective: boolean; measured: boolean;
  totalKeys: number; forgeableKeys: number; pqKeys: number; worstStatus: FipsStatus;
  groups: RoleGroup[]; headline: string; scopeNote: string;
}

const CHIP: Record<FipsStatus, { label: string; color: string; bg: string }> = {
  pq_approved:    { label: 'PQC', color: '#4ade80', bg: 'rgba(34, 197, 94, 0.12)' },
  approved:       { label: 'Approved', color: '#4ade80', bg: 'rgba(34, 197, 94, 0.12)' },
  acceptable:     { label: 'Sunset', color: '#fbbf24', bg: 'rgba(251, 191, 36, 0.12)' },
  restricted:     { label: 'Legacy only', color: '#fb923c', bg: 'rgba(251, 146, 60, 0.12)' },
  disallowed:     { label: 'Disallowed', color: '#f87171', bg: 'rgba(239, 68, 68, 0.12)' },
  non_fips:       { label: 'Not approved', color: '#f87171', bg: 'rgba(239, 68, 68, 0.12)' },
  not_applicable: { label: 'N/A', color: '#94a3b8', bg: 'rgba(255, 255, 255, 0.05)' },
  unknown:        { label: 'Unknown', color: '#94a3b8', bg: 'rgba(255, 255, 255, 0.05)' },
};

const card = (bg = '#0d1322'): React.CSSProperties => ({ background: bg, border: '1px solid rgba(255,255,255,0.1)', borderRadius: '10px', padding: '0.9rem 1rem' });
const Chip: React.FC<{ s: FipsStatus }> = ({ s }) => {
  const c = CHIP[s] || CHIP.unknown;
  return <span style={{ fontSize: '0.62rem', fontWeight: 800, textTransform: 'uppercase', letterSpacing: '0.03em', padding: '2px 7px', borderRadius: 4, color: c.color, background: c.bg, border: `1px solid ${c.color}33` }}>{c.label}</span>;
};

export const SigningKeysInventory: React.FC<{ tenant: string }> = ({ tenant }) => {
  const [inv, setInv] = useState<Inventory | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [open, setOpen] = useState<string | null>(null);

  const load = React.useCallback(() => {
    const ctrl = new AbortController();
    setLoading(true); setError(null);
    (async () => {
      try {
        const qs = tenant ? `?tenant=${encodeURIComponent(tenant)}` : '';
        const res = await fetch(`/api/signing/inventory${qs}`, { credentials: 'include', signal: ctrl.signal });
        if (!res.ok) { const e = await res.json().catch(() => ({})); throw new Error(e.error || `HTTP ${res.status}`); }
        setInv(await res.json());
      } catch (err: any) {
        if (err.name !== 'AbortError') setError(err.message || 'Failed to load signing-key inventory');
      } finally { setLoading(false); }
    })();
    return () => ctrl.abort();
  }, [tenant]);

  useEffect(() => load(), [load]);

  if (loading) return <div style={{ color: '#94a3b8', padding: '1.5rem', textAlign: 'center' }}><RefreshCw size={16} className="spin" style={{ verticalAlign: '-3px', marginRight: 8 }} />Loading signing-key inventory…</div>;
  if (error) return <div style={{ ...card('rgba(239,68,68,0.08)'), borderColor: 'rgba(248,113,113,0.4)', color: '#fca5a5' }}>{error}</div>;
  if (!inv) return null;

  return (
    <div style={{ marginTop: '0.5rem', color: '#cbd5e1', fontSize: '0.85rem', lineHeight: 1.55 }}>
      {/* Headline */}
      <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontSize: '1.05rem', fontWeight: 800, color: '#fff', marginBottom: '0.3rem' }}>
        <KeyRound size={18} color="#67e8f9" /> Internal Signing Keys
      </div>
      <div style={{ color: inv.forgeableKeys > 0 ? '#fca5a5' : '#86efac', fontWeight: 600, marginBottom: '0.8rem' }}>
        {inv.forgeableKeys > 0 ? <AlertTriangle size={14} style={{ verticalAlign: '-2px', marginRight: 6 }} /> : <ShieldCheck size={14} style={{ verticalAlign: '-2px', marginRight: 6 }} />}
        {inv.headline}
      </div>

      {inv.measured && (
        <div style={{ display: 'flex', gap: '0.6rem', marginBottom: '1rem', flexWrap: 'wrap' }}>
          {[['Signing keys', inv.totalKeys, '#e2e8f0'], ['Shor-forgeable', inv.forgeableKeys, inv.forgeableKeys > 0 ? '#f87171' : '#64748b'], ['Post-quantum', inv.pqKeys, inv.pqKeys > 0 ? '#4ade80' : '#64748b']].map(([l, v, col]) => (
            <div key={String(l)} style={{ ...card('rgba(0,0,0,0.25)'), padding: '0.5rem 0.9rem' }}>
              <div style={{ fontSize: '1.3rem', fontWeight: 800, color: col as string }}>{v as number}</div>
              <div style={{ fontSize: '0.64rem', color: '#94a3b8', textTransform: 'uppercase', letterSpacing: '0.03em' }}>{l as string}</div>
            </div>
          ))}
        </div>
      )}

      {/* Role groups, worst-first */}
      {inv.groups.map(g => {
        const expanded = open === g.role;
        return (
          <div key={g.role} style={{ ...card(), marginBottom: '0.6rem', padding: 0, overflow: 'hidden' }}>
            <button
              onClick={() => setOpen(expanded ? null : g.role)}
              style={{ width: '100%', background: 'transparent', border: 'none', cursor: 'pointer', color: '#e2e8f0', padding: '0.8rem 1rem', display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '0.75rem', textAlign: 'left' }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
                <ChevronRight size={15} style={{ transform: expanded ? 'rotate(90deg)' : 'none', transition: 'transform 0.15s', color: '#67e8f9' }} />
                <span style={{ fontWeight: 700 }}>{g.label}</span>
                <span style={{ fontSize: '0.72rem', color: '#94a3b8' }}>{g.count} key{g.count === 1 ? '' : 's'}</span>
              </div>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                {g.forgeableCount > 0 && <span style={{ fontSize: '0.68rem', color: '#f87171', fontWeight: 600 }}>{g.forgeableCount} forgeable</span>}
                <Chip s={g.worstStatus} />
              </div>
            </button>

            {expanded && (
              <div style={{ borderTop: '1px solid rgba(255,255,255,0.08)' }}>
                {g.keys.map(k => (
                  <div key={k.id} style={{ padding: '0.7rem 1rem 0.7rem 2.1rem', borderBottom: '1px solid rgba(255,255,255,0.05)' }}>
                    <div style={{ display: 'flex', alignItems: 'baseline', justifyContent: 'space-between', gap: '0.6rem', flexWrap: 'wrap' }}>
                      <div style={{ fontWeight: 600, color: '#e2e8f0', wordBreak: 'break-word' }}>
                        {k.name} <span style={{ color: '#64748b', fontWeight: 400, fontSize: '0.76rem' }}>· {k.algorithm}{k.keyBits ? ` ${k.keyBits}` : ''}{k.source ? ` · ${k.source}` : ''}</span>
                      </div>
                      <Chip s={k.status} />
                    </div>
                    <div style={{ fontSize: '0.76rem', color: k.pqSignature ? '#86efac' : '#fca5a5', marginTop: '0.25rem' }}>
                      {k.pqSignature ? 'Post-quantum signature — not forgeable by Shor.' : `Shor-forgeable — ${k.forgery}`}
                    </div>
                    <div style={{ fontSize: '0.64rem', color: '#64748b', marginTop: '0.2rem' }}>
                      role rule: {k.rule_id} ({k.confidence} confidence)
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        );
      })}

      {/* Honesty: scope note */}
      <div style={{ ...card('rgba(0,0,0,0.2)'), marginTop: '0.8rem', fontSize: '0.74rem', color: '#94a3b8', fontStyle: 'italic' }}>
        {inv.scopeNote}
      </div>
    </div>
  );
};

export default SigningKeysInventory;
