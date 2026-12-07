import React, { useEffect, useState } from 'react';
import { Network, AlertTriangle, ShieldCheck, ShieldAlert, RefreshCw, GitBranch } from 'lucide-react';

/**
 * Fleet CA hierarchy + CA-migration blast radius (axis #2, Phase 1 UI). Renders
 * GET /api/pki/hierarchy: discovered certificates linked into the org CA forest,
 * A1-graded, with per-CA blast radius (how many certs/hosts/services a CA
 * migration touches) and an honest scope note. The server is the only grader;
 * this view only displays. Orphan CAs (no discovered parent, not self-signed)
 * are flagged as incomplete capture, never assumed to chain to a public root.
 */

type FipsStatus = 'pq_approved' | 'approved' | 'acceptable' | 'restricted' | 'disallowed' | 'non_fips' | 'not_applicable' | 'unknown';

interface PkiNode {
  id: string; subjectDn: string; issuerDn: string; role: string; depth: number;
  parentId: string | null; childIds: string[]; isCa: boolean; isSelfSigned: boolean;
  orphan: boolean; a1Status: FipsStatus; pqSignature: boolean;
  signatureLabel: string | null; notAfter: string | null;
  linkRule: string; linkConfidence: string; chainReadiness: FipsStatus;
}
interface CaBlastRadius {
  caId: string; caSubject: string; a1Status: FipsStatus; pqSignature: boolean;
  directChildren: number; transitiveCerts: number; affectedHosts: number;
  affectedServices: number; earliestExpiry: string | null; note: string;
}
interface PkiReadiness {
  measured: boolean; totalCerts: number; roots: number; classicalRoots: number;
  orphanCas: number; byStatus: Record<string, number>; worstStatus: FipsStatus;
  weakestLinkSummary: string;
}
interface Forest {
  scope: string; collective: boolean; measured: boolean;
  nodes: PkiNode[]; rootIds: string[]; blastRadius: CaBlastRadius[];
  readiness: PkiReadiness; scopeNote: string;
}

const CHIP: Record<FipsStatus, { label: string; color: string }> = {
  pq_approved:    { label: 'PQC', color: '#4ade80' },
  approved:       { label: 'Approved', color: '#4ade80' },
  acceptable:     { label: 'Sunset', color: '#fbbf24' },
  restricted:     { label: 'Legacy only', color: '#fb923c' },
  disallowed:     { label: 'Disallowed', color: '#f87171' },
  non_fips:       { label: 'Not approved', color: '#f87171' },
  not_applicable: { label: 'N/A', color: '#94a3b8' },
  unknown:        { label: 'Unknown', color: '#94a3b8' },
};

const card = (bg = '#0d1322'): React.CSSProperties => ({ background: bg, border: '1px solid rgba(255,255,255,0.1)', borderRadius: '10px', padding: '0.9rem 1rem' });
const Chip: React.FC<{ s: FipsStatus }> = ({ s }) => {
  const c = CHIP[s] || CHIP.unknown;
  return <span style={{ fontSize: '0.62rem', fontWeight: 800, textTransform: 'uppercase', letterSpacing: '0.03em', padding: '2px 7px', borderRadius: 4, color: c.color, background: `${c.color}1f`, border: `1px solid ${c.color}33` }}>{c.label}</span>;
};
const roleLabel = (r: string) => r === 'root' ? 'Root CA' : r === 'intermediate' ? 'Intermediate CA' : 'Leaf';

export const PkiHierarchyView: React.FC<{ tenant: string }> = ({ tenant }) => {
  const [forest, setForest] = useState<Forest | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const load = React.useCallback(() => {
    const ctrl = new AbortController();
    setLoading(true); setError(null);
    (async () => {
      try {
        const qs = tenant ? `?tenant=${encodeURIComponent(tenant)}` : '';
        const res = await fetch(`/api/pki/hierarchy${qs}`, { credentials: 'include', signal: ctrl.signal });
        if (!res.ok) { const e = await res.json().catch(() => ({})); throw new Error(e.error || `HTTP ${res.status}`); }
        setForest(await res.json());
      } catch (err: any) {
        if (err.name !== 'AbortError') setError(err.message || 'Failed to load CA hierarchy');
      } finally { setLoading(false); }
    })();
    return () => ctrl.abort();
  }, [tenant]);

  useEffect(() => load(), [load]);

  if (loading) return <div style={{ color: '#94a3b8', padding: '1.5rem', textAlign: 'center' }}><RefreshCw size={16} className="spin" style={{ verticalAlign: '-3px', marginRight: 8 }} />Loading CA hierarchy…</div>;
  if (error) return <div style={{ ...card('rgba(239,68,68,0.08)'), borderColor: 'rgba(248,113,113,0.4)', color: '#fca5a5' }}>{error}</div>;
  if (!forest) return null;

  const r = forest.readiness;

  // Nodes indexed for a shallow tree render (root-most first already).
  const byId = new Map(forest.nodes.map(n => [n.id, n]));
  const brById = new Map(forest.blastRadius.map(b => [b.caId, b]));

  const renderNode = (n: PkiNode, depth: number): React.ReactNode => {
    const br = brById.get(n.id);
    return (
      <div key={n.id} style={{ marginLeft: depth * 18, borderLeft: depth ? '1px solid rgba(255,255,255,0.08)' : 'none', paddingLeft: depth ? 12 : 0, marginTop: '0.4rem' }}>
        <div style={{ ...card('rgba(0,0,0,0.22)'), padding: '0.55rem 0.8rem' }}>
          <div style={{ display: 'flex', alignItems: 'baseline', justifyContent: 'space-between', gap: '0.6rem', flexWrap: 'wrap' }}>
            <div style={{ fontWeight: 600, color: '#e2e8f0', wordBreak: 'break-word' }}>
              <GitBranch size={12} style={{ verticalAlign: '-1px', marginRight: 5, color: '#67e8f9' }} />
              {n.subjectDn}
              <span style={{ color: '#64748b', fontWeight: 400, fontSize: '0.74rem' }}> · {roleLabel(n.role)}{n.signatureLabel ? ` · ${n.signatureLabel}` : ''}</span>
            </div>
            <Chip s={n.a1Status} />
          </div>
          {n.orphan && (
            <div style={{ fontSize: '0.72rem', color: '#fbbf24', marginTop: '0.25rem' }}>
              <AlertTriangle size={12} style={{ verticalAlign: '-2px', marginRight: 4 }} />
              Orphan CA — issuer not among discovered certificates (incomplete capture; not assumed to chain to a public root).
            </div>
          )}
          {n.parentId && (
            <div style={{ fontSize: '0.64rem', color: '#64748b', marginTop: '0.2rem' }}>
              linked to issuer via {n.linkRule === 'aki-ski' ? 'AKI→SKI (RFC 5280)' : n.linkRule === 'dn' ? 'issuer/subject DN match' : n.linkRule} ({n.linkConfidence} confidence)
            </div>
          )}
          {br && (br.transitiveCerts > 0 || br.affectedHosts > 0) && (
            <div style={{ fontSize: '0.72rem', color: br.pqSignature ? '#86efac' : '#fca5a5', marginTop: '0.3rem' }}>
              Migration blast radius: {br.transitiveCerts} dependent cert{br.transitiveCerts === 1 ? '' : 's'}
              {br.affectedHosts > 0 ? `, ${br.affectedHosts} host${br.affectedHosts === 1 ? '' : 's'}` : ''}
              {br.affectedServices > 0 ? `, ${br.affectedServices} service${br.affectedServices === 1 ? '' : 's'}` : ''}
              {br.earliestExpiry ? ` · earliest dependent expiry ${new Date(br.earliestExpiry).toISOString().slice(0, 10)}` : ''}
            </div>
          )}
        </div>
        {n.childIds.map(cid => { const c = byId.get(cid); return c ? renderNode(c, depth + 1) : null; })}
      </div>
    );
  };

  return (
    <div style={{ marginTop: '0.5rem', color: '#cbd5e1', fontSize: '0.85rem', lineHeight: 1.55 }}>
      <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontSize: '1.05rem', fontWeight: 800, color: '#fff', marginBottom: '0.3rem' }}>
        <Network size={18} color="#67e8f9" /> CA Hierarchy &amp; Migration Blast Radius
      </div>
      <div style={{ color: r.classicalRoots > 0 ? '#fca5a5' : '#86efac', fontWeight: 600, marginBottom: '0.8rem' }}>
        {r.classicalRoots > 0 ? <ShieldAlert size={14} style={{ verticalAlign: '-2px', marginRight: 6 }} /> : <ShieldCheck size={14} style={{ verticalAlign: '-2px', marginRight: 6 }} />}
        {r.weakestLinkSummary}
      </div>

      {!forest.measured ? (
        <div style={{ ...card('rgba(0,0,0,0.2)'), color: '#94a3b8' }}>
          No certificates discovered for this tenant yet. The CA hierarchy fills in as endpoint
          trust-stores, TLS probes and PKI/KMS connectors surface certificates.
        </div>
      ) : (
        <>
          <div style={{ display: 'flex', gap: '0.6rem', marginBottom: '1rem', flexWrap: 'wrap' }}>
            {[['Certificates', r.totalCerts, '#e2e8f0'], ['Root CAs', r.roots, '#e2e8f0'], ['Shor-forgeable roots', r.classicalRoots, r.classicalRoots > 0 ? '#f87171' : '#64748b'], ['Orphan CAs', r.orphanCas, r.orphanCas > 0 ? '#fbbf24' : '#64748b']].map(([l, v, col]) => (
              <div key={String(l)} style={{ ...card('rgba(0,0,0,0.25)'), padding: '0.5rem 0.9rem' }}>
                <div style={{ fontSize: '1.3rem', fontWeight: 800, color: col as string }}>{v as number}</div>
                <div style={{ fontSize: '0.64rem', color: '#94a3b8', textTransform: 'uppercase', letterSpacing: '0.03em' }}>{l as string}</div>
              </div>
            ))}
          </div>

          {/* Forest: each root and its descendants. Orphans (no root) render at top level too. */}
          {forest.rootIds.map(id => { const n = byId.get(id); return n ? renderNode(n, 0) : null; })}
          {forest.nodes.filter(n => n.orphan && !forest.rootIds.includes(n.id) && !n.parentId).map(n => renderNode(n, 0))}
        </>
      )}

      <div style={{ ...card('rgba(0,0,0,0.2)'), marginTop: '0.8rem', fontSize: '0.74rem', color: '#94a3b8', fontStyle: 'italic' }}>
        {forest.scopeNote}
      </div>
    </div>
  );
};

export default PkiHierarchyView;
