import React, { useEffect, useState } from 'react';
import { X, FileText, AlertTriangle, ShieldCheck, Layers, RefreshCw } from 'lucide-react';

/**
 * In-app PQC Executive Roadmap (interactive). Renders the same deterministic
 * report the PDF/DOCX/HTML exports use (GET /api/reports/executive?format=json),
 * including the crypto Purpose Breakdown (P1) and the "what breaks" Migration
 * Size Impact (P2). Downloads reuse the parent's handler.
 */

type Urgency = 'immediate_hndl' | 'forgery_planned' | 'hardening' | 'review';

interface PurposeBreakdown { purpose: string; label: string; count: number; urgency: Urgency; urgencyLabel: string; standard: string; }
interface MigrationFriction { signingAssets: number; kexAssets: number; firmwareOrRootAssets: number; headline: string; detail: string; }
interface FirmwareRootInference { inferred: boolean; codeSigningAssets: number; caTrustAnchorAssets: number; inferredRootAssets: number; headline: string; detail: string; caveat: string; measuredSuccessor: string; }
interface SizeImpactFinding { constraint_label: string; limit_bytes: number; size_after: number; severity: string; rationale: string; remediation: string; }
interface SizeImpact { from_algo: string; to_algo: string; size_before: number; size_after: number; blowup: number | null; findings: SizeImpactFinding[]; note: string; }
interface Priority { rank: number; title: string; severity: string; exposure: string; rationale: string; purposeLabel?: string; sizeImpact?: SizeImpact; }
interface Remediation { finding: string; replacement: string; standard: string; effort: string; how: string; }
interface RoadmapPhase { phase: string; window: string; mandate: string; status: string; actions: string[]; }
interface GradeDriver { key: string; label: string; points: number; max: number; ratio: number; detail: string; }
interface PostureProjection {
  current: { score: number; grade: string };
  afterConfigFix: { score: number; grade: string; cleared: number };
  afterFullMigration: { score: number; grade: string };
  toTarget: { migrateVulnerable: number; clearConfig: number; score: number; grade: string } | null;
}
interface RoadmapReport {
  scopeLabel: string; collective: boolean; generatedAt: string; reportId: string; riskGrade: string;
  riskScore: number; gradeDrivers: GradeDriver[]; gradeWeights: { shor: number; hndl: number; config: number; pqc: number };
  targetGrade: string; projection: PostureProjection;
  totals: { tenants: number; machines: number; assets: number; vulnerable: number; pqcReady: number; hndlExposed: number; configFindings: number; avgRisk: number; vulnPct: number };
  mosca: { verdict: string; detail: string };
  priorities: Priority[]; remediation: Remediation[]; roadmap: RoadmapPhase[];
  purposeBreakdown: PurposeBreakdown[]; migrationFriction: MigrationFriction;
  firmwareRootInference?: FirmwareRootInference; summary: string;
}

const URGENCY_COLOR: Record<Urgency, string> = {
  immediate_hndl: '#f87171', forgery_planned: '#fbbf24', hardening: '#60a5fa', review: '#64748b',
};
const SEV_COLOR: Record<string, string> = { critical: '#f87171', high: '#fb923c', medium: '#fbbf24', low: '#64748b' };
const IMPACT_SEV_COLOR: Record<string, string> = { blocker: '#f87171', degraded: '#fb923c', advisory: '#fbbf24' };

export interface PqcRoadmapModalProps {
  tenantFilter: string;                       // 'all' = fleet-wide (collective)
  onClose: () => void;
  onDownload: (format: 'pdf' | 'docx' | 'html') => void;
}

const card = (bg = '#0d1322'): React.CSSProperties => ({ background: bg, border: '1px solid #e2e8f0', borderRadius: '10px', padding: '0.9rem 1rem' });
const h2: React.CSSProperties = { fontSize: '0.95rem', fontWeight: 700, margin: '1.4rem 0 0.6rem', color: '#0f172a', borderBottom: '1px solid #e2e8f0', paddingBottom: '0.4rem' };

const STATUS_COLOR: Record<string, string> = { Complete: '#34d399', 'In progress': '#fbbf24', Planned: '#60a5fa' };

/** Lay the deterministic roadmap phases onto a shared year axis (a mini-Gantt).
 * Windows look like "2024–2025", "2027–2030" or "by 2033"; an open-ended "by"
 * window starts where the previous phase ended. */
interface TimelineBand { phase: RoadmapPhase; start: number; end: number; }
const buildTimeline = (phases: RoadmapPhase[]): { bands: TimelineBand[]; axisMin: number; axisMax: number; ticks: number[] } => {
  const allYears = phases.flatMap(p => (p.window.match(/\d{4}/g) || []).map(Number));
  const axisMin = allYears.length ? Math.min(...allYears) : new Date().getFullYear();
  const axisMax = allYears.length ? Math.max(...allYears) : axisMin + 1;
  let prevEnd = axisMin;
  const bands = phases.map(phase => {
    const yrs = (phase.window.match(/\d{4}/g) || []).map(Number);
    let start: number; let end: number;
    if (/by/i.test(phase.window) && yrs.length === 1) { start = prevEnd; end = yrs[0]; }
    else if (yrs.length >= 2) { start = yrs[0]; end = yrs[yrs.length - 1]; }
    else if (yrs.length === 1) { start = yrs[0]; end = yrs[0] + 1; }
    else { start = prevEnd; end = prevEnd + 1; }
    prevEnd = Math.max(prevEnd, end);
    return { phase, start, end };
  });
  const ticks: number[] = [];
  for (let y = axisMin; y <= axisMax; y++) ticks.push(y);
  return { bands, axisMin, axisMax, ticks };
};
const pct = (y: number, min: number, max: number) => (max > min ? ((y - min) / (max - min)) * 100 : 0);

const PqcRoadmapModal: React.FC<PqcRoadmapModalProps> = ({ tenantFilter, onClose, onDownload }) => {
  const [report, setReport] = useState<RoadmapReport | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [expandedPriority, setExpandedPriority] = useState<number | null>(null);

  useEffect(() => {
    const ctrl = new AbortController();
    (async () => {
      setLoading(true); setError(null);
      try {
        const isFleet = tenantFilter === 'all';
        const qs = isFleet ? 'scope=collective&format=json' : `tenant=${encodeURIComponent(tenantFilter)}&format=json`;
        const res = await fetch(`/api/reports/executive?${qs}`, { credentials: 'include', signal: ctrl.signal });
        if (!res.ok) { const e = await res.json().catch(() => ({})); throw new Error(e.error || `HTTP ${res.status}`); }
        setReport(await res.json());
      } catch (err: any) {
        if (err.name !== 'AbortError') setError(err.message || 'Failed to load roadmap');
      } finally {
        setLoading(false);
      }
    })();
    return () => ctrl.abort();
  }, [tenantFilter]);

  const friction = report?.migrationFriction;
  const showFriction = !!friction && (friction.signingAssets > 0 || friction.kexAssets > 0);
  const fwInfer = report?.firmwareRootInference;
  const showFwInfer = !!fwInfer && fwInfer.inferredRootAssets > 0;
  const timeline = report ? buildTimeline(report.roadmap) : null;

  return (
    <div
      style={{ position: 'fixed', inset: 0, background: 'rgba(15, 23, 42, 0.06)', backdropFilter: 'blur(6px)', display: 'flex', alignItems: 'flex-start', justifyContent: 'center', zIndex: 1000, padding: '2rem 1.5rem', overflowY: 'auto' }}
      onClick={(e) => { if (e.target === e.currentTarget) onClose(); }}
    >
      <div style={{ background: '#ffffff', border: '1px solid #e2e8f0', borderRadius: '14px', width: '100%', maxWidth: '880px', boxShadow: '0 24px 60px rgba(15, 23, 42, 0.12)', color: '#0f172a', fontSize: '0.85rem', lineHeight: 1.55 }}>
        {/* Header */}
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: '1rem', padding: '1.4rem 1.6rem', borderBottom: '2px solid var(--accent-cyan, rgba(2, 132, 199, 0.4))' }}>
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontSize: '1.15rem', fontWeight: 800, color: '#0f172a' }}>
              <FileText size={20} color="#059669" /> PQC Executive Roadmap
            </div>
            {report && (
              <div style={{ color: '#475569', fontSize: '0.78rem', marginTop: '0.3rem' }}>
                {report.scopeLabel}{report.collective ? ` · ${report.totals.tenants} tenants` : ''} · {report.generatedAt} · {report.reportId}
              </div>
            )}
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
            {report && (
              <div style={{ textAlign: 'center' }}>
                <div style={{ fontSize: '1.9rem', fontWeight: 800, lineHeight: 1, color: report.riskGrade[0] === 'F' ? '#dc2626' : report.riskGrade[0] === 'A' ? '#059669' : '#b45309' }}>{report.riskGrade}</div>
                <div style={{ fontSize: '0.6rem', letterSpacing: '0.08em', color: '#475569', textTransform: 'uppercase' }}>Risk Grade</div>
              </div>
            )}
            <button onClick={onClose} aria-label="Close" style={{ background: 'transparent', border: 'none', color: '#475569', cursor: 'pointer', padding: '0.3rem' }}><X size={20} /></button>
          </div>
        </div>

        <div style={{ padding: '1.2rem 1.6rem 1.6rem' }}>
          {loading && <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', color: '#475569', padding: '2rem 0' }}><RefreshCw size={16} className="spin" /> Building roadmap from the cryptographic inventory…</div>}
          {error && <div style={{ ...card('rgba(239,68,68,0.12)'), borderColor: 'rgba(220, 38, 38, 0.4)', color: '#dc2626' }}>Could not load the roadmap: {error}</div>}

          {report && !loading && (
            <>
              {/* Executive summary */}
              {report.summary && <p style={{ marginTop: 0, color: '#0f172a' }}>{report.summary}</p>}

              {/* Mosca verdict */}
              <div style={{ ...card(report.mosca.verdict === 'ON TRACK' ? 'rgba(16,185,129,0.12)' : 'rgba(239,68,68,0.12)'), borderColor: report.mosca.verdict === 'ON TRACK' ? 'rgba(5, 150, 105, 0.4)' : 'rgba(220, 38, 38, 0.4)', marginTop: '0.8rem' }}>
                <div style={{ fontWeight: 700, color: report.mosca.verdict === 'ON TRACK' ? '#059669' : '#fca5a5' }}>Mosca verdict (X + Y &gt; Z): {report.mosca.verdict}</div>
                <div style={{ color: '#475569', fontSize: '0.8rem', marginTop: '0.3rem' }}>{report.mosca.detail}</div>
              </div>

              {/* KPIs */}
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit,minmax(110px,1fr))', gap: '0.7rem', marginTop: '0.9rem' }}>
                {[['Endpoints', report.totals.machines], ['Assets', report.totals.assets], ['Vulnerable', `${report.totals.vulnerable} (${report.totals.vulnPct}%)`], ['HNDL exposed', report.totals.hndlExposed], ['Config findings', report.totals.configFindings], ['PQC-ready', report.totals.pqcReady], ['Risk score', `${report.riskScore}/100`]].map(([l, v]) => (
                  <div key={String(l)} style={card()}>
                    <div style={{ fontSize: '1.25rem', fontWeight: 800, color: '#0f172a' }}>{v}</div>
                    <div style={{ fontSize: '0.68rem', color: '#475569', textTransform: 'uppercase', letterSpacing: '0.04em' }}>{l}</div>
                  </div>
                ))}
              </div>

              {/* How the grade is calculated + projection */}
              {report.gradeDrivers?.length > 0 && (
                <>
                  <div style={h2}>How this grade is calculated</div>
                  <div style={{ color: '#475569', fontSize: '0.78rem', marginBottom: '0.5rem' }}>
                    A 0–100 quantum-risk score (0 = fully post-quantum, 100 = critical) mapped to an A+…F letter — the same engine the live console posture card uses. The score is a weighted blend of four factors:
                  </div>
                  <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '0.8rem' }}>
                    <thead><tr>{['Factor', 'Points', 'What it measures'].map(hd => (
                      <th key={hd} style={{ textAlign: 'left', padding: '0.35rem 0.5rem', borderBottom: '1px solid #e2e8f0', color: '#0f172a' }}>{hd}</th>
                    ))}</tr></thead>
                    <tbody>
                      {report.gradeDrivers.map(d => (
                        <tr key={d.key}>
                          <td style={{ padding: '0.35rem 0.5rem', borderBottom: '1px solid #e2e8f0', color: '#0f172a', fontWeight: 600 }}>{d.label}</td>
                          <td style={{ padding: '0.35rem 0.5rem', borderBottom: '1px solid #e2e8f0', color: '#b45309', fontWeight: 600, whiteSpace: 'nowrap' }}>{d.points} / {d.max}</td>
                          <td style={{ padding: '0.35rem 0.5rem', borderBottom: '1px solid #e2e8f0', color: '#475569' }}>{d.detail}</td>
                        </tr>
                      ))}
                      <tr>
                        <td style={{ padding: '0.35rem 0.5rem', color: '#0f172a', fontWeight: 800 }}>Quantum Risk Score</td>
                        <td style={{ padding: '0.35rem 0.5rem', color: '#0f172a', fontWeight: 800, whiteSpace: 'nowrap' }}>{report.riskScore} / 100</td>
                        <td style={{ padding: '0.35rem 0.5rem', color: '#0f172a' }}>Grade {report.riskGrade}</td>
                      </tr>
                    </tbody>
                  </table>

                  <div style={h2}>Projected grade after remediation</div>
                  <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit,minmax(150px,1fr))', gap: '0.7rem' }}>
                    {[['Current', report.projection.current.grade, report.projection.current.score, '#fbbf24'],
                      ['Config findings cleared', report.projection.afterConfigFix.grade, report.projection.afterConfigFix.score, '#60a5fa'],
                      ['Full PQC migration', report.projection.afterFullMigration.grade, report.projection.afterFullMigration.score, '#34d399']].map(([l, g, s, c]) => (
                      <div key={String(l)} style={card()}>
                        <div style={{ fontSize: '1.4rem', fontWeight: 800, color: c as string }}>{g}</div>
                        <div style={{ fontSize: '0.68rem', color: '#475569' }}>{l} · {s}/100</div>
                      </div>
                    ))}
                  </div>
                  <div style={{ ...card(report.projection.toTarget ? 'rgba(239,68,68,0.10)' : 'rgba(16,185,129,0.12)'), borderColor: report.projection.toTarget ? 'rgba(220, 38, 38, 0.4)' : 'rgba(5, 150, 105, 0.4)', marginTop: '0.7rem', fontSize: '0.82rem', color: '#0f172a' }}>
                    {report.projection.toTarget
                      ? <>To reach <strong>{report.targetGrade} or better</strong>: migrate <strong>{report.projection.toTarget.migrateVulnerable}</strong> of the {report.totals.vulnerable} quantum-vulnerable assets to PQC{report.projection.toTarget.clearConfig ? <> and clear the <strong>{report.projection.toTarget.clearConfig}</strong> configuration findings</> : null} → projected <strong>{report.projection.toTarget.grade}</strong> ({report.projection.toTarget.score}/100). <span style={{ color: '#475569' }}>Prioritize the {report.totals.hndlExposed} Harvest-Now-Decrypt-Later assets first — they carry the most weight and are harvestable today.</span></>
                      : <>This scope is already at {report.targetGrade} or better. Maintain continuous CBOM attestation to hold the grade.</>}
                  </div>
                </>
              )}

              {/* Cryptographic Purpose Breakdown (P1) */}
              {report.purposeBreakdown?.length > 0 && (
                <>
                  <div style={h2}><Layers size={14} style={{ verticalAlign: '-2px', marginRight: 6 }} />Cryptographic Purpose Breakdown</div>
                  <div style={{ color: '#475569', fontSize: '0.78rem', marginBottom: '0.5rem' }}>What the quantum-vulnerable crypto is <em>used for</em> — key establishment is an immediate Harvest-Now-Decrypt-Later concern; signatures and trust anchors are a planned forgery concern.</div>
                  <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '0.8rem' }}>
                    <thead><tr>{['Purpose', 'Vulnerable', 'Threat urgency', 'NIST target'].map(th => <th key={th} style={{ textAlign: 'left', padding: '0.4rem 0.5rem', background: 'rgba(15, 23, 42, 0.024)', color: '#0f172a', fontWeight: 600 }}>{th}</th>)}</tr></thead>
                    <tbody>
                      {report.purposeBreakdown.map(p => (
                        <tr key={p.purpose} style={{ borderBottom: '1px solid #e2e8f0' }}>
                          <td style={{ padding: '0.4rem 0.5rem', fontWeight: 600, color: '#0f172a' }}>{p.label}</td>
                          <td style={{ padding: '0.4rem 0.5rem' }}>{p.count}</td>
                          <td style={{ padding: '0.4rem 0.5rem', color: URGENCY_COLOR[p.urgency] }}>{p.urgencyLabel}</td>
                          <td style={{ padding: '0.4rem 0.5rem', color: '#475569' }}>{p.standard}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </>
              )}

              {/* Migration Size Impact — What Breaks (P2) */}
              {showFriction && friction && (
                <>
                  <div style={h2}><AlertTriangle size={14} style={{ verticalAlign: '-2px', marginRight: 6 }} />Migration Size Impact — “What Breaks”</div>
                  <div style={{ ...card('rgba(239,68,68,0.1)'), borderColor: 'rgba(220, 38, 38, 0.45)' }}>
                    <div style={{ fontWeight: 700, color: '#dc2626' }}>{friction.headline}</div>
                    <div style={{ color: '#475569', fontSize: '0.8rem', marginTop: '0.4rem' }}>{friction.detail}</div>
                    <div style={{ display: 'flex', gap: '0.6rem', marginTop: '0.7rem', flexWrap: 'wrap' }}>
                      {[['Signature-bearing', friction.signingAssets], ['Key-establishment', friction.kexAssets], ['Firmware / root-of-trust', friction.firmwareOrRootAssets]].map(([l, v]) => (
                        <div key={String(l)} style={{ ...card('rgba(0,0,0,0.25)'), padding: '0.5rem 0.75rem' }}>
                          <div style={{ fontSize: '1.1rem', fontWeight: 800, color: Number(v) > 0 ? '#b45309' : '#475569' }}>{v}</div>
                          <div style={{ fontSize: '0.64rem', color: '#475569', textTransform: 'uppercase' }}>{l}</div>
                        </div>
                      ))}
                    </div>
                  </div>
                </>
              )}

              {/* Firmware / Root-of-Trust Readiness — INFERRED (axis #4 interim) */}
              {showFwInfer && fwInfer && (
                <>
                  <div style={h2}>
                    <Layers size={14} style={{ verticalAlign: '-2px', marginRight: 6 }} />
                    Firmware / Root-of-Trust Readiness
                    <span style={{ marginLeft: 8, fontSize: '0.6rem', fontWeight: 800, textTransform: 'uppercase', letterSpacing: '0.04em', padding: '2px 7px', borderRadius: 4, background: 'rgba(180,83,9,0.18)', color: '#b45309', border: '1px solid rgba(217, 119, 6, 0.4)' }}>
                      Inferred · not a firmware scan
                    </span>
                  </div>
                  <div style={{ ...card('rgba(180,83,9,0.08)'), borderColor: 'rgba(217, 119, 6, 0.3)' }}>
                    <div style={{ fontWeight: 700, color: '#b45309' }}>{fwInfer.headline}</div>
                    <div style={{ color: '#475569', fontSize: '0.8rem', marginTop: '0.4rem' }}>{fwInfer.detail}</div>
                    <div style={{ display: 'flex', gap: '0.6rem', marginTop: '0.7rem', flexWrap: 'wrap' }}>
                      {[['Code / data signing', fwInfer.codeSigningAssets], ['CA trust anchors', fwInfer.caTrustAnchorAssets]].map(([l, v]) => (
                        <div key={String(l)} style={{ ...card('rgba(0,0,0,0.25)'), padding: '0.5rem 0.75rem' }}>
                          <div style={{ fontSize: '1.1rem', fontWeight: 800, color: Number(v) > 0 ? '#b45309' : '#475569' }}>{v}</div>
                          <div style={{ fontSize: '0.64rem', color: '#475569', textTransform: 'uppercase' }}>{l}</div>
                        </div>
                      ))}
                    </div>
                    <div style={{ marginTop: '0.7rem', paddingTop: '0.6rem', borderTop: '1px solid #e2e8f0', fontSize: '0.74rem', color: '#0f172a', fontStyle: 'italic' }}>
                      {fwInfer.caveat}
                    </div>
                    <div style={{ marginTop: '0.4rem', fontSize: '0.74rem', color: '#475569' }}>
                      {fwInfer.measuredSuccessor}
                    </div>
                  </div>
                </>
              )}

              {/* Top priorities */}
              <div style={h2}>Top Migration Priorities</div>
              {report.priorities.length === 0 ? <div style={{ color: '#475569' }}>No quantum-vulnerable assets identified.</div> :
                report.priorities.map(p => {
                  const si = p.sizeImpact;
                  const open = expandedPriority === p.rank;
                  const hasImpact = !!si && (si.findings.length > 0 || (si.blowup ?? 0) > 1);
                  return (
                  <div key={p.rank} style={{ ...card(), borderLeft: `3px solid ${SEV_COLOR[p.severity] || '#e2e8f0'}`, marginBottom: '0.5rem' }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', gap: '0.5rem', alignItems: 'baseline' }}>
                      <div style={{ fontWeight: 700, color: '#0f172a' }}>
                        <span style={{ fontSize: '0.64rem', fontWeight: 800, textTransform: 'uppercase', padding: '1px 6px', borderRadius: 4, background: 'rgba(15, 23, 42, 0.048)', color: SEV_COLOR[p.severity] || '#475569', marginRight: 8 }}>{p.severity}</span>
                        P{p.rank} · {p.title}
                      </div>
                      {hasImpact && (
                        <button onClick={() => setExpandedPriority(open ? null : p.rank)} style={{ background: 'transparent', border: 'none', color: '#0f172a', cursor: 'pointer', fontSize: '0.74rem', whiteSpace: 'nowrap' }}>
                          {open ? 'Hide' : 'What breaks? →'}
                        </button>
                      )}
                    </div>
                    <div style={{ color: '#475569', fontSize: '0.78rem', marginTop: '0.25rem' }}>{p.rationale}</div>
                    {open && si && (
                      <div style={{ marginTop: '0.6rem', borderTop: '1px solid #e2e8f0', paddingTop: '0.6rem' }}>
                        <div style={{ fontSize: '0.78rem', color: '#0f172a', fontWeight: 600 }}>
                          {si.from_algo.toUpperCase()} → {si.to_algo.toUpperCase()}{si.blowup ? ` · ${si.blowup}× larger` : ''} ({si.size_before || '?'} B → {si.size_after} B)
                        </div>
                        {si.findings.length === 0 ? <div style={{ color: '#475569', fontSize: '0.76rem', marginTop: 4 }}>No fixed-size constraints flagged for this migration.</div> :
                          si.findings.map((f, i) => (
                            <div key={i} style={{ fontSize: '0.76rem', borderLeft: `3px solid ${IMPACT_SEV_COLOR[f.severity] || '#e2e8f0'}`, paddingLeft: 8, marginTop: 6 }}>
                              <div><span style={{ fontSize: '0.62rem', fontWeight: 800, textTransform: 'uppercase', color: IMPACT_SEV_COLOR[f.severity], marginRight: 6 }}>{f.severity}</span><strong style={{ color: '#0f172a' }}>{f.constraint_label}</strong> <span style={{ color: '#475569' }}>· {f.size_after} B vs {f.limit_bytes} B nominal</span></div>
                              <div style={{ color: '#475569', marginTop: 2 }}>{f.rationale}</div>
                              <div style={{ color: '#475569', marginTop: 2, fontStyle: 'italic' }}>Fix: {f.remediation}</div>
                            </div>
                          ))}
                        <div style={{ color: '#475569', fontSize: '0.7rem', marginTop: 6 }}>{si.note}</div>
                      </div>
                    )}
                  </div>
                );})}

              {/* Remediation */}
              {report.remediation.length > 0 && (
                <>
                  <div style={h2}>Remediation Recommendations</div>
                  <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '0.8rem' }}>
                    <thead><tr>{['Finding', 'Replacement', 'Standard', 'Effort'].map(th => <th key={th} style={{ textAlign: 'left', padding: '0.4rem 0.5rem', background: 'rgba(15, 23, 42, 0.024)', color: '#0f172a', fontWeight: 600 }}>{th}</th>)}</tr></thead>
                    <tbody>
                      {report.remediation.map((rem, i) => (
                        <tr key={i} style={{ borderBottom: '1px solid #e2e8f0' }}>
                          <td style={{ padding: '0.4rem 0.5rem' }}><strong style={{ color: '#0f172a' }}>{rem.finding}</strong><div style={{ color: '#475569', fontSize: '0.72rem', marginTop: 2 }}>{rem.how}</div></td>
                          <td style={{ padding: '0.4rem 0.5rem', color: '#475569' }}>{rem.replacement}</td>
                          <td style={{ padding: '0.4rem 0.5rem', color: '#475569' }}>{rem.standard}</td>
                          <td style={{ padding: '0.4rem 0.5rem', color: '#475569' }}>{rem.effort}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </>
              )}

              {/* Roadmap phases */}
              <div style={h2}>Migration Roadmap</div>

              {/* Phased timeline (mini-Gantt over a shared year axis) */}
              {timeline && timeline.bands.length > 0 && (
                <div style={{ ...card(), marginBottom: '0.8rem', overflowX: 'auto' }}>
                  <div style={{ minWidth: '540px' }}>
                    <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.6rem 1rem', marginBottom: '0.7rem' }}>
                      {(['Complete', 'In progress', 'Planned'] as const).map(s => (
                        <span key={s} style={{ display: 'inline-flex', alignItems: 'center', gap: '0.35rem', fontSize: '0.68rem', color: '#475569' }}>
                          <span style={{ width: 10, height: 10, borderRadius: 3, background: STATUS_COLOR[s] }} /> {s}
                        </span>
                      ))}
                    </div>

                    {/* Year axis */}
                    <div style={{ display: 'grid', gridTemplateColumns: '150px 1fr', alignItems: 'center', marginBottom: '0.4rem' }}>
                      <div />
                      <div style={{ position: 'relative', height: '16px' }}>
                        {timeline.ticks.map(y => (
                          <div key={y} style={{ position: 'absolute', left: `${pct(y, timeline.axisMin, timeline.axisMax)}%`, transform: 'translateX(-50%)', fontSize: '0.62rem', color: '#475569', whiteSpace: 'nowrap' }}>{y}</div>
                        ))}
                      </div>
                    </div>

                    {/* One bar per phase */}
                    {timeline.bands.map((b, i) => {
                      const color = STATUS_COLOR[b.phase.status] || '#60a5fa';
                      const left = pct(b.start, timeline.axisMin, timeline.axisMax);
                      const width = Math.max(pct(b.end, timeline.axisMin, timeline.axisMax) - left, 7);
                      const shortName = b.phase.phase.split(/\s[—–-]\s/)[0]; // "Phase 2"
                      return (
                        <div key={i} style={{ display: 'grid', gridTemplateColumns: '150px 1fr', alignItems: 'center', gap: '0.5rem', margin: '0.28rem 0' }}>
                          <div style={{ fontSize: '0.7rem', color: '#0f172a', fontWeight: 600, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }} title={b.phase.phase}>{shortName}</div>
                          <div style={{ position: 'relative', height: '22px', background: 'rgba(15, 23, 42, 0.024)', borderRadius: 5 }}>
                            {timeline.ticks.map(y => (
                              <div key={y} style={{ position: 'absolute', left: `${pct(y, timeline.axisMin, timeline.axisMax)}%`, top: 0, bottom: 0, width: 1, background: 'rgba(15, 23, 42, 0.03)' }} />
                            ))}
                            <div style={{ position: 'absolute', left: `${left}%`, width: `${width}%`, top: 3, bottom: 3, background: color, opacity: 0.85, borderRadius: 4, display: 'flex', alignItems: 'center', paddingLeft: 7, minWidth: 0 }}>
                              <span style={{ fontSize: '0.6rem', fontWeight: 700, color: '#0f172a', whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }}>{b.phase.window}</span>
                            </div>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>
              )}

              {/* Phase detail cards (deterministic, from the CBOM) */}
              {report.roadmap.map((ph, i) => (
                <div key={i} style={{ ...card(), marginBottom: '0.5rem', borderLeft: `3px solid ${STATUS_COLOR[ph.status] || '#60a5fa'}` }}>
                  <div style={{ fontWeight: 700, color: '#0f172a' }}>{ph.phase} <span style={{ fontSize: '0.64rem', fontWeight: 700, padding: '1px 8px', borderRadius: 999, background: 'rgba(2, 132, 199, 0.135)', color: '#0f172a', marginLeft: 6 }}>{ph.status}</span></div>
                  <div style={{ color: '#475569', fontSize: '0.72rem', margin: '2px 0 6px' }}>{ph.window} · {ph.mandate}</div>
                  <ul style={{ margin: 0, paddingLeft: '1.1rem', color: '#475569' }}>{ph.actions.map((a, j) => <li key={j}>{a}</li>)}</ul>
                </div>
              ))}

              {/* Three-wave execution schedule — vendor-neutral, counts from this scope's CBOM */}
              <div style={h2}><Layers size={14} style={{ verticalAlign: '-2px', marginRight: 6 }} />Three-Wave Execution Schedule</div>
              <div style={{ color: '#475569', fontSize: '0.78rem', marginBottom: '0.7rem' }}>
                Sequence the migration by what the crypto protects. Windows are quantum-safe transition targets aligned to the phased roadmap above — adjust to your own risk profile. Asset counts are live from this scope’s cryptographic inventory.
              </div>
              {([
                {
                  key: 'transit', title: 'Wave 1 — Data in Transit', window: '2025 – 2027', accent: '#22d3ee',
                  count: friction?.kexAssets ?? 0, countLabel: 'key-establishment assets in scope',
                  scope: 'Post-quantum key establishment across TLS, IPsec and SSH to neutralize “Harvest Now, Decrypt Later” capture. Start with hybrid X25519MLKEM768 on ingress, then extend to messaging, databases and transaction channels.',
                },
                {
                  key: 'rest', title: 'Wave 2 — Data at Rest', window: '2026 – 2028', accent: '#a78bfa',
                  count: null, countLabel: '',
                  scope: 'Quantum-safe symmetric protection (AES-256) and key-hierarchy hardening across storage, databases, applications and backups. Rotate envelope / data-encryption keys and confirm 256-bit strength end to end.',
                },
                {
                  key: 'trust', title: 'Wave 3 — Trust & Identity', window: '2027 – 2030', accent: '#34d399',
                  count: friction?.signingAssets ?? 0, countLabel: 'signature / trust-anchor assets in scope',
                  scope: 'Post-quantum authentication, PKI and digital signatures (ML-DSA, with SLH-DSA / LMS-XMSS for firmware and roots of trust), extending into operating systems, middleware and secure-boot chains.',
                  extra: (friction?.firmwareOrRootAssets ?? 0) > 0 ? `${friction?.firmwareOrRootAssets} are firmware / root-of-trust keys — the fixed-slot hard case (may need header re-layout or hardware changes, not a config switch).` : '',
                },
              ] as Array<{ key: string; title: string; window: string; accent: string; count: number | null; countLabel: string; scope: string; extra?: string }>).map(w => (
                <div key={w.key} style={{ ...card(), marginBottom: '0.5rem', borderLeft: `3px solid ${w.accent}`, display: 'flex', flexDirection: 'column', gap: '0.35rem' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.6rem', flexWrap: 'wrap' }}>
                    <div style={{ fontWeight: 700, color: '#0f172a' }}>{w.title}</div>
                    <span style={{ fontSize: '0.64rem', fontWeight: 700, padding: '2px 9px', borderRadius: 999, background: `${w.accent}22`, color: w.accent, border: `1px solid ${w.accent}55`, whiteSpace: 'nowrap' }}>Target {w.window}</span>
                  </div>
                  <div style={{ color: '#475569', fontSize: '0.78rem' }}>{w.scope}</div>
                  {(w.count !== null && w.count !== undefined) && (
                    <div style={{ display: 'inline-flex', alignItems: 'center', gap: '0.4rem', marginTop: '0.1rem' }}>
                      <span style={{ fontSize: '0.95rem', fontWeight: 800, color: w.count > 0 ? w.accent : '#475569' }}>{w.count}</span>
                      <span style={{ fontSize: '0.68rem', color: '#475569', textTransform: 'uppercase', letterSpacing: '0.03em' }}>{w.countLabel}</span>
                    </div>
                  )}
                  {w.extra ? <div style={{ color: '#b45309', fontWeight: 600, fontSize: '0.72rem' }}>{w.extra}</div> : null}
                </div>
              ))}

              {/* Export row — HTML is the printable/shareable copy (Print → Save as PDF) */}
              <div style={{ display: 'flex', gap: '0.6rem', marginTop: '1.4rem', flexWrap: 'wrap', alignItems: 'center', borderTop: '1px solid #e2e8f0', paddingTop: '1rem' }}>
                <button onClick={() => onDownload('html')} className="btn-secondary" style={{ padding: '0.45rem 0.85rem', fontSize: '0.78rem', borderColor: 'rgba(5, 150, 105, 0.4)', color: '#059669', background: 'rgba(5, 150, 105, 0.108)' }}><FileText size={13} style={{ verticalAlign: '-2px', marginRight: 5 }} />Open printable report</button>
                <span style={{ color: '#475569', fontSize: '0.72rem' }}>Use your browser’s <strong>Print → Save as PDF</strong> for a shareable copy.</span>
                <div style={{ flex: 1 }} />
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.35rem', color: '#475569', fontSize: '0.72rem' }}><ShieldCheck size={13} /> Deterministic · computed from the CBOM</div>
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
};

export default PqcRoadmapModal;
