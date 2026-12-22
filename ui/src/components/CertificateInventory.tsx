import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { AlertTriangle, ChevronDown, ChevronRight, Download, FileBadge, RefreshCw, Search } from 'lucide-react';
import { downloadCsv } from '../lib/csv';
import { CertExpiryAlertsButton, CertExpiryAlertsPanel } from './CertExpiryAlerts';

/**
 * Certificate inventory and expiry. Renders GET /api/pki/inventory: every certificate
 * found by agents and probes, where it is, which service uses it and when it ends.
 * Status, grading and sorting come from the server; this view only displays and filters.
 */

type Expiry = 'expired' | 'critical' | 'warning' | 'upcoming' | 'ok' | 'unknown';

interface Location {
  source: string; host: string | null; path: string | null; service: string | null;
  confidence: string | null; managedBy: string | null; lastSeen: string; stale: boolean;
  server: string | null; liveCheck: string | null; keyMatch: string | null; configPath: string | null;
}
interface Cert {
  id: string; subject: string; issuer: string; names: string[]; nameCount: number; serial: string | null;
  fingerprint: string; isCa: boolean; selfSigned: boolean; keyAlgorithm: string | null; keyBits: number | null;
  signature: string | null; a1Status: string; publicTls: boolean; clientAuth: boolean; publicClientAuth: boolean;
  notBefore: string | null; notAfter: string | null; status: Expiry; daysLeft: number | null;
  inUse: boolean; stale: boolean; lastSeen: string; managedBy: string[]; issues: string[]; locations: Location[];
}
interface Inventory {
  summary: {
    total: number; inUse: number; byStatus: Record<Expiry, number>; caCertificates: number;
    notSeenRecently: number; publicClientAuth: number; withIssues: number;
  };
  hosts: { total: number; reporting: number };
  truncated: boolean;
  certificates: Cert[];
}

type Filter = 'all' | Expiry | 'clientAuth' | 'issues' | 'ca' | 'stale';

const EXPIRY: Record<Expiry, { label: string; color: string }> = {
  expired:  { label: 'Expired', color: '#f87171' },
  critical: { label: 'Critical', color: '#fb923c' },
  warning:  { label: 'Warning', color: '#fbbf24' },
  upcoming: { label: 'Upcoming', color: '#67e8f9' },
  ok:       { label: 'OK', color: '#4ade80' },
  unknown:  { label: 'Unknown', color: '#94a3b8' },
};
const GRADE: Record<string, { label: string; color: string }> = {
  pq_approved: { label: 'PQC', color: '#4ade80' }, approved: { label: 'Approved', color: '#4ade80' },
  acceptable: { label: 'Sunset', color: '#fbbf24' }, restricted: { label: 'Legacy only', color: '#fb923c' },
  disallowed: { label: 'Disallowed', color: '#f87171' }, non_fips: { label: 'Not approved', color: '#f87171' },
};
const ISSUE: Record<string, string> = {
  not_served: 'The web server is configured to use this certificate but is serving a different one. It may need a reload.',
  served_instead: 'A web server is serving this certificate, but its configuration names a different one. It may need a reload.',
  key_mismatch: 'The configured private key does not match this certificate.',
  recheck: 'Known only from an earlier probe, so it may have been renewed since. Probe the endpoint again to confirm.',
};
const EMPTY: Partial<Record<Filter, string>> = {
  clientAuth: 'No public certificates that allow client authentication.',
  issues: 'No certificate problems found.',
  ca: 'No CA certificates found outside the operating system trust stores.',
  stale: 'Every certificate location has been seen recently.',
};

const card = (bg = 'rgba(0,0,0,0.22)'): React.CSSProperties => ({ background: bg, border: '1px solid rgba(255,255,255,0.1)', borderRadius: 10, padding: '0.9rem 1rem' });
const button: React.CSSProperties = { background: 'rgba(255,255,255,0.06)', border: '1px solid rgba(255,255,255,0.15)', borderRadius: 6, color: '#e2e8f0', padding: '0.45rem 0.8rem', fontSize: '0.8rem', fontWeight: 600, cursor: 'pointer', display: 'inline-flex', alignItems: 'center', gap: 6 };

const Chip: React.FC<{ label: string; color: string }> = ({ label, color }) => (
  <span style={{ fontSize: '0.66rem', fontWeight: 800, padding: '2px 7px', borderRadius: 4, color, background: `${color}1f`, border: `1px solid ${color}33`, whiteSpace: 'nowrap' }}>{label}</span>
);

const day = (iso: string | null) => (iso ? iso.slice(0, 10) : 'Unknown');
const plural = (n: number, word: string) => `${n.toLocaleString()} ${word}${n === 1 ? '' : 's'}`;
const timeLeft = (c: Cert) => {
  if (c.daysLeft === null) return 'No end date read';
  if (c.status === 'expired') { const d = -c.daysLeft - 1; return d < 1 ? 'Expired today' : `Expired ${plural(d, 'day')} ago`; }
  return c.daysLeft < 1 ? 'Less than a day left' : `${plural(c.daysLeft, 'day')} left`;
};
const keyLabel = (c: Cert) => (c.keyAlgorithm ? `${c.keyAlgorithm}${c.keyBits ? ` ${c.keyBits}` : ''}` : 'Unknown key');
const serverName = (s: string | null) => (s === 'apache' ? 'Apache' : s === 'nginx' ? 'Nginx' : 'Web server');

const sourceLabel = (l: Location): string => {
  if (l.source === 'probe') return 'Public probe';
  if (l.source === 'agent_probe') return `Probed from ${l.host || 'a host'}`;
  if (l.source === 'agent_service') return `${serverName(l.server)} on ${l.host || 'unknown host'}`;
  return `File or store on ${l.host || 'unknown host'}`;
};
const evidence = (l: Location): string => {
  if (l.source !== 'agent_service') return '';
  switch (l.liveCheck) {
    case 'match': return 'Confirmed by a live connection';
    case 'different': return 'Configured, but a different certificate is served';
    case 'served_instead': return 'Served, but not the configured certificate';
    case 'unreachable': return 'Configured; the service did not answer';
    default: return 'Configured; not checked live';
  }
};

const matches = (c: Cert, f: Filter): boolean => {
  if (f === 'ca') return c.isCa;
  if (f === 'stale') return !c.isCa && c.stale;
  if (c.isCa || c.stale) return false; // the headline counts leave these out
  if (f === 'all') return true;
  if (f === 'clientAuth') return c.publicClientAuth;
  if (f === 'issues') return c.issues.length > 0;
  return c.status === f;
};

const PAGE = 100;

export const CertificateInventory: React.FC<{ tenant: string }> = ({ tenant }) => {
  const [data, setData] = useState<Inventory | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [filter, setFilter] = useState<Filter>('all');
  const [query, setQuery] = useState('');
  const [open, setOpen] = useState<string | null>(null);
  const [shown, setShown] = useState(PAGE);
  const [alertsOpen, setAlertsOpen] = useState(false);
  const [alertsVersion, setAlertsVersion] = useState(0);

  const load = useCallback(() => {
    const ctrl = new AbortController();
    setLoading(true); setError(null);
    (async () => {
      try {
        const qs = tenant ? `?tenant=${encodeURIComponent(tenant)}` : '';
        const res = await fetch(`/api/pki/inventory${qs}`, { credentials: 'include', signal: ctrl.signal });
        if (!res.ok) { const e = await res.json().catch(() => ({})); throw new Error(e.error || `HTTP ${res.status}`); }
        setData(await res.json());
      } catch (err: any) {
        if (err.name === 'AbortError') return;
        setError(err.message || 'Could not load certificates.');
      }
      setLoading(false);
    })();
    return () => ctrl.abort();
  }, [tenant]);
  useEffect(() => { setData(null); return load(); }, [load]);
  useEffect(() => { setShown(PAGE); setOpen(null); }, [filter, query]);

  const rows = useMemo(() => {
    const q = query.trim().toLowerCase();
    return (data?.certificates || []).filter(c => matches(c, filter) && (!q ||
      [c.subject, c.issuer, c.serial, c.fingerprint, ...c.names, ...c.locations.flatMap(l => [l.host, l.path, l.service])]
        .some(v => v && v.toLowerCase().includes(q))));
  }, [data, filter, query]);

  if (loading && !data) return <div role="status" style={{ color: '#94a3b8', padding: '1.5rem', textAlign: 'center' }}><RefreshCw size={16} className="spin" style={{ verticalAlign: '-3px', marginRight: 8 }} />Loading certificates…</div>;
  if (error && !data) return (
    <div role="alert" style={{ ...card('rgba(239,68,68,0.08)'), color: '#fca5a5', display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '1rem', flexWrap: 'wrap' }}>
      {error}<button style={button} onClick={load}><RefreshCw size={13} /> Try again</button>
    </div>
  );
  if (!data) return null;

  const s = data.summary;
  const tiles: [Filter, string, number, string][] = [
    ['all', 'Certificates', s.total, '#e2e8f0'],
    ['expired', 'Expired', s.byStatus.expired, EXPIRY.expired.color],
    ['critical', 'Critical', s.byStatus.critical, EXPIRY.critical.color],
    ['warning', 'Warning', s.byStatus.warning, EXPIRY.warning.color],
    ['upcoming', 'Upcoming', s.byStatus.upcoming, EXPIRY.upcoming.color],
    ['issues', 'Problems', s.withIssues, '#fbbf24'],
    ['clientAuth', 'Public client authentication', s.publicClientAuth, '#c4b5fd'],
    ['ca', 'CA certificates', s.caCertificates, '#e2e8f0'],
  ];
  if (s.notSeenRecently > 0) tiles.push(['stale', 'Not seen recently', s.notSeenRecently, '#94a3b8']);
  if (s.byStatus.unknown > 0) tiles.push(['unknown', 'Unknown expiry', s.byStatus.unknown, '#94a3b8']);

  const exportCsv = () => downloadCsv(`certificates-${new Date().toISOString().slice(0, 10)}.csv`,
    ['Subject', 'Names', 'Issuer', 'Valid from', 'Valid to', 'Days left', 'Status', 'In use', 'Key', 'Signature', 'CA', 'Public', 'Client authentication', 'Managed by', 'Serial', 'SHA-256', 'Locations', 'Problems'],
    rows.map(c => [c.subject, c.names.join(' '), c.issuer, day(c.notBefore), day(c.notAfter), c.daysLeft, EXPIRY[c.status].label, c.inUse ? 'Yes' : 'No',
      keyLabel(c), c.signature, c.isCa ? 'Yes' : 'No', c.publicTls ? 'Yes' : 'No', c.clientAuth ? 'Yes' : 'No', c.managedBy.join(' '), c.serial, c.fingerprint,
      c.locations.map(l => [sourceLabel(l), l.service, l.path].filter(Boolean).join(' ')).join('; '), c.issues.map(i => ISSUE[i] || i).join(' ')]));

  const nothingYet = data.certificates.length === 0;
  const { total: hosts, reporting } = data.hosts;

  return (
    <div style={{ marginTop: '0.5rem', color: '#cbd5e1', fontSize: '0.85rem', lineHeight: 1.55 }}>
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '0.75rem', flexWrap: 'wrap', marginBottom: '0.8rem' }}>
        <div>
          <h3 style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontSize: '1.05rem', fontWeight: 800, color: '#fff', margin: 0 }}>
            <FileBadge size={18} color="#67e8f9" /> Certificates
          </h3>
          <div style={{ color: '#94a3b8', fontSize: '0.78rem' }}>
            {hosts === 0 ? 'No hosts enrolled yet.' : `${reporting} of ${plural(hosts, 'host')} reporting certificate details.`}
            {reporting < hosts && ' The others need a newer agent version.'}
          </div>
        </div>
        <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
          <CertExpiryAlertsButton tenant={tenant} open={alertsOpen} onToggle={() => setAlertsOpen(o => !o)} version={alertsVersion} />
          <button style={button} onClick={load} disabled={loading}><RefreshCw size={13} className={loading ? 'spin' : undefined} /> Refresh</button>
          <button style={{ ...button, opacity: rows.length ? 1 : 0.5 }} onClick={exportCsv} disabled={!rows.length}><Download size={13} /> Export CSV</button>
        </div>
      </div>

      {alertsOpen && <CertExpiryAlertsPanel tenant={tenant} onSaved={() => setAlertsVersion(v => v + 1)} />}

      {error && <div role="alert" style={{ ...card('rgba(239,68,68,0.08)'), color: '#fca5a5', marginBottom: '0.8rem' }}>Could not refresh: {error}</div>}

      {nothingYet ? (
        <div style={{ ...card(), color: '#94a3b8' }}>
          No certificates yet. They appear after a host with a current agent syncs, or after you probe a public endpoint in the CA Hierarchy tab.
        </div>
      ) : (
        <>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(118px, 1fr))', gap: '0.6rem', marginBottom: '0.9rem' }}>
            {tiles.map(([key, label, count, color]) => (
              <button key={key} onClick={() => setFilter(key)} aria-pressed={filter === key}
                style={{ ...card(filter === key ? 'rgba(56,189,248,0.14)' : undefined), borderColor: filter === key ? '#38bdf8' : 'rgba(255,255,255,0.1)', padding: '0.5rem 0.8rem', textAlign: 'left', cursor: 'pointer', font: 'inherit' }}>
                <div style={{ fontSize: '1.3rem', fontWeight: 800, color: count > 0 ? color : '#64748b' }}>{count.toLocaleString()}</div>
                <div style={{ fontSize: '0.72rem', color: '#94a3b8' }}>{label}</div>
              </button>
            ))}
          </div>

          {filter === 'clientAuth' && (
            <div style={{ ...card('rgba(196,181,253,0.07)'), marginBottom: '0.8rem' }}>
              Public CAs are removing client authentication from TLS certificates. Chrome's cutoff for new certificates is reported as 15 March 2027, and some CAs stop earlier.
              If a service uses one of these to identify itself to another system, plan to move that use to a private CA before the next renewal.
            </div>
          )}

          <div style={{ position: 'relative', marginBottom: '0.8rem' }}>
            <Search size={14} style={{ position: 'absolute', left: 10, top: 10, color: '#64748b' }} />
            <input value={query} onChange={e => setQuery(e.target.value)} aria-label="Search certificates"
              placeholder="Search by name, issuer, host, path or serial number"
              style={{ width: '100%', boxSizing: 'border-box', background: '#0b1120', border: '1px solid rgba(255,255,255,0.15)', borderRadius: 6, color: '#e2e8f0', padding: '0.5rem 0.65rem 0.5rem 2rem', fontSize: '0.82rem' }} />
          </div>

          {data.truncated && <div style={{ color: '#fbbf24', marginBottom: '0.6rem' }}>Showing the first 5,000 certificates. Counts cover only these.</div>}

          {rows.length === 0 ? (
            <div style={{ ...card(), color: '#94a3b8' }}>
              {query ? 'No certificates match this search.' : EMPTY[filter] || 'No certificates in this group.'}
            </div>
          ) : rows.slice(0, shown).map(c => {
            const e = EXPIRY[c.status];
            const isOpen = open === c.id;
            const services = [...new Set(c.locations.map(l => l.service).filter(Boolean))] as string[];
            const hostNames = new Set(c.locations.map(l => l.host).filter(Boolean));
            return (
              <div key={c.id} style={{ ...card(), padding: 0, marginBottom: '0.45rem', borderLeft: `3px solid ${e.color}` }}>
                <button onClick={() => setOpen(isOpen ? null : c.id)} aria-expanded={isOpen}
                  style={{ width: '100%', background: 'none', border: 'none', color: 'inherit', font: 'inherit', textAlign: 'left', cursor: 'pointer', padding: '0.6rem 0.8rem', display: 'flex', gap: '0.8rem', alignItems: 'center', flexWrap: 'wrap' }}>
                  {isOpen ? <ChevronDown size={14} color="#64748b" /> : <ChevronRight size={14} color="#64748b" />}
                  <span style={{ flex: '1 1 230px', minWidth: 0 }}>
                    <span style={{ fontWeight: 700, color: '#e2e8f0', overflowWrap: 'anywhere' }}>{c.subject}</span>
                    <span style={{ display: 'block', fontSize: '0.74rem', color: '#94a3b8', overflowWrap: 'anywhere' }}>
                      {c.selfSigned ? 'Self-signed' : `Issued by ${c.issuer}`} · {keyLabel(c)}
                    </span>
                  </span>
                  <span style={{ flex: '1 1 170px', minWidth: 0, fontSize: '0.76rem', color: '#cbd5e1', overflowWrap: 'anywhere' }}>
                    {services.length ? services.slice(0, 2).join(', ') + (services.length > 2 ? ` and ${services.length - 2} more` : '') : 'No service identified'}
                    <span style={{ display: 'block', color: '#94a3b8' }}>
                      {hostNames.size ? plural(hostNames.size, 'host') : 'Public endpoint'}{c.managedBy.length ? ` · managed by ${c.managedBy.join(', ')}` : ''}
                    </span>
                  </span>
                  <span style={{ flex: '0 0 150px', fontSize: '0.78rem' }}>
                    <span style={{ color: e.color, fontWeight: 700 }}>{timeLeft(c)}</span>
                    <span style={{ display: 'block', color: '#94a3b8' }}>{day(c.notAfter)}</span>
                  </span>
                  <span style={{ flex: '0 0 auto', display: 'flex', gap: 6, alignItems: 'center' }}>
                    {c.issues.length > 0 && <AlertTriangle size={15} color="#fbbf24" aria-label="Has a problem" />}
                    <Chip {...e} />
                  </span>
                </button>
                {isOpen && (
                  <div style={{ borderTop: '1px solid rgba(255,255,255,0.08)', padding: '0.7rem 0.9rem 0.8rem', fontSize: '0.78rem' }}>
                    {c.issues.map(i => (
                      <div key={i} style={{ color: '#fbbf24', marginBottom: '0.45rem' }}><AlertTriangle size={13} style={{ verticalAlign: '-2px', marginRight: 5 }} />{ISSUE[i] || i}</div>
                    ))}
                    <dl style={{ display: 'grid', gridTemplateColumns: 'minmax(110px, max-content) 1fr', gap: '0.2rem 1rem', margin: '0 0 0.7rem' }}>
                      {([
                        ['Names', c.names.length ? `${c.names.slice(0, 20).join(', ')}${c.nameCount > 20 ? ` and ${c.nameCount - 20} more` : ''}` : 'None'],
                        ['Valid', `${day(c.notBefore)} to ${day(c.notAfter)}`],
                        ['Signature', <>{c.signature || 'Unknown'} <Chip {...(GRADE[c.a1Status] || { label: 'Not graded', color: '#94a3b8' })} /></>],
                        ['Use', [c.isCa && 'CA certificate', c.publicTls && 'Public TLS', c.clientAuth && 'Client authentication'].filter(Boolean).join(', ') || 'Private or unknown'],
                        ['Serial', c.serial || 'Unknown'],
                        ['SHA-256', c.fingerprint],
                      ] as [string, React.ReactNode][]).map(([k, v]) => (
                        <React.Fragment key={k}>
                          <dt style={{ color: '#94a3b8' }}>{k}</dt>
                          <dd style={{ margin: 0, color: '#e2e8f0', overflowWrap: 'anywhere' }}>{v}</dd>
                        </React.Fragment>
                      ))}
                    </dl>
                    <div style={{ color: '#94a3b8', fontWeight: 700, marginBottom: '0.25rem' }}>{plural(c.locations.length, 'location')}</div>
                    {c.locations.slice(0, 50).map((l, i) => (
                      <div key={i} style={{ padding: '0.35rem 0', borderTop: i ? '1px solid rgba(255,255,255,0.05)' : 'none', overflowWrap: 'anywhere' }}>
                        <span style={{ color: '#e2e8f0' }}>{sourceLabel(l)}{l.service ? ` · ${l.service}` : ''}</span>
                        <span style={{ color: l.stale ? '#fbbf24' : '#94a3b8' }}> · {l.stale ? 'not seen since' : 'last seen'} {day(l.lastSeen)}</span>
                        {l.path && <div style={{ color: '#94a3b8', fontFamily: 'monospace', fontSize: '0.74rem' }}>{l.path}</div>}
                        {evidence(l) && <div style={{ color: '#94a3b8' }}>{evidence(l)}{l.confidence ? ` (${l.confidence} confidence)` : ''}</div>}
                      </div>
                    ))}
                    {c.locations.length > 50 && <div style={{ color: '#94a3b8' }}>and {c.locations.length - 50} more</div>}
                  </div>
                )}
              </div>
            );
          })}
          {rows.length > shown && (
            <button style={{ ...button, marginTop: '0.4rem' }} onClick={() => setShown(n => n + PAGE)}>Show more ({(rows.length - shown).toLocaleString()} left)</button>
          )}
        </>
      )}
    </div>
  );
};

export default CertificateInventory;
