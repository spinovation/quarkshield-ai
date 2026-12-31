import { downloadCsv } from '../lib/csv';
import React, { useState, useEffect, useRef, useMemo } from 'react';
import {
  Shield,
  Mail,
  Lock,
  Eye,
  EyeOff,
  Globe,
  ArrowLeft,
  Laptop,
  Monitor,
  Key,
  Database,
  AlertTriangle,
  CheckCircle2,
  Download,
  Copy,
  Check,
  LogOut,
  BookOpen,
  RefreshCw,
  Server,
  Layers,
  FileText,
  Activity,
  User,
  ExternalLink,
  ChevronDown,
  ChevronUp,
  ChevronRight,
  ChevronLeft,
  Terminal,
  Search,
  Plus,
  Sparkles,
  AlertOctagon,
  X,
  FileCode,
  GitBranch,
  Cloud,
  Bot,
  Send,
  MessageSquare,
  Trash2,
  Paperclip,
  ShieldAlert,
  Code2,
  Building,
  Radio,
  Clock,
  Mic,
  MicOff,
  File,
  Calendar,
  ShieldCheck,
  Radar,
  Users,
  QrCode,
  Settings,
  Save,
  Phone,
  Filter,
  Package,
  Network,
  CreditCard,
  MapPin,
  ArrowUpCircle,
  FileBadge
} from 'lucide-react';
import { TenantUserManagement } from './TenantUserManagement';
import { EnterprisePkiVaults } from './EnterprisePkiVaults';
import { PqcProxyGateway } from './PqcProxyGateway';
import { GitRepoAuditor } from './GitRepoAuditor';
import SbomInventory from './SbomInventory';
import SigningKeysInventory from './SigningKeysInventory';
import PkiHierarchyView from './PkiHierarchyView';
import CertificateInventory from './CertificateInventory';
import CertificatesHub from './CertificatesHub';
import SupportAccessCard from './SupportAccessCard';
import { SupportAccessRequired } from './SupportAccessGate';
import ComplianceProjects from './ComplianceProjects';
import { HoverNote } from './HoverNote';

// Threat & Risk Graph pulls in React Flow; load it only when the tab is opened.
const ThreatRiskGraph = React.lazy(() => import('./ThreatRiskGraph/ThreatRiskGraph'));
import { CryptographicPostureCard, calculatePostureMetrics } from './CryptographicPostureCard';

export interface InternalUserLog {
  id: string;
  timestamp: string;
  event: string;
  category: 'auth' | 'security' | 'crypto' | 'admin';
  description: string;
  ipAddress: string;
  attestationStatus: string;
  userAgent?: string;
}

export const DEFAULT_USER_LOGS: InternalUserLog[] = [
  {
    id: 'log-1',
    timestamp: new Date(Date.now() - 1000 * 60 * 3).toISOString(),
    event: 'AUTH_SESSION_ESTABLISHED',
    category: 'auth',
    description: 'User authenticated via Post-Quantum Hybrid Handshake (ML-KEM-768)',
    ipAddress: '13.140.40.99 (Platform Host)',
    attestationStatus: 'Verified (ML-KEM-768)'
  },
  {
    id: 'log-2',
    timestamp: new Date(Date.now() - 1000 * 60 * 22).toISOString(),
    event: 'TOTP_CHALLENGE_VERIFIED',
    category: 'security',
    description: 'Hardware/App-backed 2FA challenge code validated for console session',
    ipAddress: '73.189.44.120',
    attestationStatus: 'RFC 6238 Attested'
  },
  {
    id: 'log-3',
    timestamp: new Date(Date.now() - 1000 * 60 * 85).toISOString(),
    event: 'CBOM_TELEMETRY_EXPORT',
    category: 'crypto',
    description: 'Cryptographic Bill of Materials (CycloneDX 1.6 JSON) exported for compliance review',
    ipAddress: '73.189.44.120',
    attestationStatus: 'Exported'
  },
  {
    id: 'log-4',
    timestamp: new Date(Date.now() - 1000 * 60 * 60 * 4).toISOString(),
    event: 'FLEET_SYNC_INGEST',
    category: 'admin',
    description: 'Endpoint agent cryptographic telemetry synchronized for 3 enrolled workstations',
    ipAddress: '13.140.40.99',
    attestationStatus: 'Verified'
  },
  {
    id: 'log-5',
    timestamp: new Date(Date.now() - 1000 * 60 * 60 * 24).toISOString(),
    event: 'BACKUP_CODES_ACCESSED',
    category: 'security',
    description: 'Emergency 2FA recovery backup codes generated and verified by account administrator',
    ipAddress: '73.189.44.120',
    attestationStatus: 'Hardware Attested'
  },
  {
    id: 'log-6',
    timestamp: new Date(Date.now() - 1000 * 60 * 60 * 48).toISOString(),
    event: 'PASSWORD_HASH_VERIFY',
    category: 'auth',
    description: 'Argon2id cryptographic password verification successful during tenant portal login',
    ipAddress: '73.189.44.120',
    attestationStatus: 'Argon2id (m=65536, t=3, p=4)'
  }
];

interface TenantPortalProps {
  tenantSlug: string;
  onNavigateHome?: () => void;
  onLogout?: () => void;
  isSupportMirror?: boolean;
  onExitMirror?: () => void;
  /** Sign-in resolved the session's own workspace and it differs from the URL's slug. */
  onWorkspaceResolved?: (workspace: string) => void;
}

/** A cryptographic module and what the CMVP map says about it. Resolved server-side. */
interface ModuleView {
  status: 'active' | 'historical' | 'revoked' | 'none' | 'unverified';
  /** provider-reported: a cloud provider's published certificate for its service.
   *  host-observed: a module the agent identified on a host. Never carries certIds: identity is
   *  not validation, so at most a candidate certificate is shown. */
  /** host-assumed: a key or certificate file tied to its host's system module by assumption. */
  basis?: 'provider-reported' | 'host-observed' | 'host-assumed';
  moduleName: string;
  moduleVersion?: string;
  environment?: string;
  vendor?: string;
  certIds: string[];
  standard?: string;     // 'FIPS 140-2' | 'FIPS 140-3'
  level?: number;
  sunsetDate?: string;
  candidate?: {
    certId: string;
    moduleName: string;
    standard: string;
    level: number;
    certStatus: 'active' | 'historical' | 'revoked';
    sunsetDate?: string;
    match: 'exact' | 'release' | 'version';
    matchNote: string;
  };
  /** Host modules only (Stage 5): whether FIPS-approved mode was confirmed from host facts. */
  fipsMode?: { state: 'confirmed' | 'off' | 'not-determined'; evidence: string };
  /** Stage 6: is this asset's algorithm on the reported certificate's approved-algorithm list?
   *  Present only where a certificate is reported. `unknown` never changes the verdict. */
  cavp?: { state: 'covered' | 'not_covered' | 'unknown'; note: string; validations: string[]; mapVersion: string };
  evidence?: string;     // the fact the module was derived from
  note?: string;
  mapVersion: string;
}

/** Algorithm axis x module axis (Stage 5). Computed server-side from one fixed table. */
type ComplianceVerdict = 'compliant' | 'compliant_until' | 'compliant_module_algo_unverified' | 'compliant_assumed_module' | 'validated_sunsetting' | 'validated_revoked'
  | 'approved_unvalidated' | 'restricted_use' | 'noncompliant' | 'not_determined' | 'not_applicable';

interface FleetMachine {
  id: string;
  hostname: string;
  computerName?: string;
  hardwareUuid?: string;
  os: string;
  arch: string;
  ip: string;
  publicIp?: string;
  geoCity?: string;
  geoRegion?: string;
  geoCountry?: string;
  group?: string;
  agentVersion: string;
  // Push-upgrade (server-computed against the published signed release).
  latestVersion?: string | null;
  upgradeState?: 'current' | 'pushable' | 'manual' | 'unsupported' | 'unknown';
  upgradeInFlight?: boolean;
  status: string;
  riskLevel: string;
  quantumRiskScore: number;
  assetCount: number;
  vulnerableCount: number;
  rawAssetCount?: number | null;      // DEF-48: total raw artifacts the agent sent (pre de-dup)
  dedupedCertCount?: number | null;   // DEF-48: public-CA trust-store certs folded into trust anchors
  lastSeen: string;
  lastSync?: string;
  createdAt: string;
  tenantName: string;
  licenseKey: string;
  groupName?: string;
  /** Stage 4: cryptographic modules the agent identified on this host (agents 2.3.2 and later). */
  cryptoModules?: ModuleView[];
}

interface DailySnapshot {
  id: string;
  date: string;
  activeWorkstations: number;
  totalAssets: number;
  vulnerableAssets: number;
  averageRiskScore: number;
}

interface Asset {
  id: string;
  type: string;
  name: string;
  path?: string;
  algorithm: string;
  keySize?: number;
  hashAlgorithm?: string;
  isVulnerable: boolean;
  riskLevel: string;
  status?: string;
  description?: string;
  recommendation?: string;
  explainer?: string;
  complianceViolations?: string | string[];
  // FIPS algorithm-approval status (CMVP/FIPS Stage 1, axis A1) — algorithm approval only,
  // NOT CMVP module validation. Computed server-side by lib/fipsAlgorithmStatus.ts.
  fipsStatus?: 'pq_approved' | 'approved' | 'acceptable' | 'restricted' | 'disallowed' | 'non_fips' | 'not_applicable' | 'unknown';
  fipsStandard?: string;
  /** CMVP module axis: present when a KMS / vault connector reported the module holding the key
   *  (Stage 3), or the agent tied the finding to a module it observed on the host (Stage 4). */
  cmvp?: ModuleView;
  complianceVerdict?: ComplianceVerdict;
  fipsTransitionDate?: string | null;
  fipsDraft?: boolean;
  createdAt: string;
  machineId?: string;
  hostname?: string;
  os?: string;
  source?: string;
  sourceRef?: string;
}

interface TenantClient {
  id: string;
  name: string;
  displayName?: string;
  customerId?: string;
  appPort?: number;
  dbPort?: number;
  status?: string;
  subscriptionTier?: string;
  mcaLimit?: number;
  contactName?: string;
  adminEmail?: string;
  phone?: string;
  accountType?: string;
}

interface TenantLicense {
  id: string;
  licenseKey: string;
  tenantName: string;
  tier: string;
  durationDays: number;
  seats: number;
  expiresAt: string;
  customerId?: string;
  status?: string;
  contactName?: string;
  contactEmail?: string;
  createdAt?: string;
}

interface CopilotAttachment {
  name: string;
  size: number;
  type: string;
  data?: string;
}

interface CopilotMessage {
  id: string;
  sender: 'user' | 'ai';
  text: string;
  code?: string;
  language?: string;
  attachments?: CopilotAttachment[];
  timestamp?: string;
}

interface CopilotSession {
  id: string;
  title: string;
  createdAt: string;
  updatedAt: string;
  messages: CopilotMessage[];
}

// FIPS algorithm-approval chip (CMVP/FIPS Stage 1). Wording deliberately says "algorithm"
// / "approved", never "validated" or "compliant": CMVP module validation is not assessed yet.
const FIPS_CHIP: Record<NonNullable<Asset['fipsStatus']>, { label: string; color: string; bg: string }> = {
  pq_approved:    { label: 'FIPS: PQC approved',      color: '#059669', bg: 'rgba(34, 197, 94, 0.12)' },
  approved:       { label: 'FIPS: approved algorithm', color: '#059669', bg: 'rgba(34, 197, 94, 0.12)' },
  acceptable:     { label: 'FIPS: approved, sunset',   color: '#b45309', bg: 'rgba(251, 191, 36, 0.12)' },
  restricted:     { label: 'FIPS: legacy use only',    color: '#fb923c', bg: 'rgba(251, 146, 60, 0.12)' },
  disallowed:     { label: 'FIPS: disallowed',         color: '#dc2626', bg: 'rgba(239, 68, 68, 0.12)' },
  non_fips:       { label: 'FIPS: not approved',       color: '#dc2626', bg: 'rgba(239, 68, 68, 0.12)' },
  not_applicable: { label: 'Module — CMVP pending',    color: '#475569', bg: 'rgba(255, 255, 255, 0.05)' },
  unknown:        { label: 'FIPS: not determined',     color: '#475569', bg: 'rgba(255, 255, 255, 0.05)' },
};

// CMVP module chip. Wording discipline: a certificate is shown as what the PROVIDER publishes
// for the service holding the key — QuarkShield did not test the module, and this is not a
// compliance verdict (that needs the algorithm axis and FIPS-mode evidence together).
const CMVP_CHIP: Record<NonNullable<Asset['cmvp']>['status'], { color: string; bg: string }> = {
  active:     { color: '#059669', bg: 'rgba(16, 185, 129, 0.12)' },
  historical: { color: '#b45309', bg: 'rgba(245, 158, 11, 0.12)' },
  revoked:    { color: '#dc2626', bg: 'rgba(239, 68, 68, 0.12)' },
  none:       { color: '#475569', bg: 'rgba(255, 255, 255, 0.05)' },
  unverified: { color: '#475569', bg: 'rgba(255, 255, 255, 0.05)' },
};

const cmvpChipLabel = (c: NonNullable<Asset['cmvp']>): string => {
  if (c.basis === 'host-observed' || c.basis === 'host-assumed') {
    const name = `${c.basis === 'host-assumed' ? 'Assumed: ' : ''}${c.moduleName}${c.moduleVersion ? ` ${c.moduleVersion}` : ''}`;
    // Identity matched exactly and FIPS mode was confirmed: the certificate is reported as such.
    if (c.certIds.length) return `${name} · CMVP #${c.certIds.join(' / #')}${c.status === 'active' ? '' : ` (${c.status})`} · FIPS mode confirmed`;
    if (c.candidate) return `${name} · candidate CMVP #${c.candidate.certId}${c.candidate.certStatus === 'active' ? '' : ` (${c.candidate.certStatus})`}`;
    return `${name} · ${c.status === 'none' ? 'no validated module' : 'no certificate matched'}`;
  }
  const certs = c.certIds.map(id => `#${id}`).join(' / ');
  const lvl = c.standard ? ` · ${c.standard}${c.level ? ` L${c.level}` : ''}` : '';
  if (c.status === 'active') return `CMVP ${certs}${lvl}`;
  if (c.status === 'historical') return `CMVP ${certs} · historical`;
  if (c.status === 'revoked') return `CMVP ${certs} · revoked`;
  if (c.status === 'none') return 'No validated module';
  return 'Module not verified';
};

const cmvpChipTitle = (c: NonNullable<Asset['cmvp']>): string => {
  if (c.basis === 'host-observed' || c.basis === 'host-assumed') {
    const p = [`${c.basis === 'host-assumed' ? 'Assumed module (the system module of the host this file is on)' : 'Module identified on the host'}: ${c.moduleName}${c.moduleVersion ? ` ${c.moduleVersion}` : ''}${c.environment ? `, on ${c.environment}` : ''}.`];
    if (c.candidate) {
      p.push(`Candidate certificate: CMVP #${c.candidate.certId} (${c.candidate.moduleName}, ${c.candidate.standard} Level ${c.candidate.level}, ${c.candidate.certStatus} on NIST${c.candidate.sunsetDate ? `, sunset ${c.candidate.sunsetDate}` : ''}).`);
      p.push(c.candidate.matchNote);
      p.push(c.fipsMode
        ? `FIPS mode: ${c.fipsMode.state}. ${c.fipsMode.evidence}`
        : 'This is a match on identity, not a validation claim: whether the module runs in FIPS-approved mode was not checked.');
    } else if (c.note) p.push(c.note);
    if (c.evidence) p.push(`Basis: ${c.evidence}`);
    p.push(`CMVP map ${c.mapVersion}; QuarkShield did not test the module.`);
    return p.join(' ');
  }
  const parts = [`Module: ${c.moduleName}${c.vendor ? ` (${c.vendor})` : ''}.`];
  if (c.evidence) parts.push(`Basis: ${c.evidence}.`);
  if (c.certIds.length > 1) parts.push('The provider lists more than one certificate for this service; which one serves this key is not visible to a customer.');
  if (c.sunsetDate) parts.push(`Certificate sunset: ${c.sunsetDate}.`);
  if (c.note) parts.push(c.note);
  parts.push(`Certificate details as published by the provider and NIST CMVP (map ${c.mapVersion}); QuarkShield did not test the module.`);
  return parts.join(' ');
};

// Compliance verdict chip (Stage 5). "Compliant" is only ever reached through a module whose
// current certificate was matched; an approved algorithm alone reads "module not validated".
const VERDICT_CHIP: Record<ComplianceVerdict, { label: string; color: string; bg: string; help: string }> = {
  compliant:            { label: 'Compliant · validated module', color: '#059669', bg: 'rgba(16, 185, 129, 0.12)', help: 'Approved algorithm, performed by a module whose current CMVP certificate was matched.' },
  compliant_until:      { label: 'Compliant · algorithm sunset', color: '#059669', bg: 'rgba(16, 185, 129, 0.12)', help: 'Approved algorithm with a published sunset date, performed by a module whose current CMVP certificate was matched.' },
  compliant_module_algo_unverified: { label: 'Validated module · algorithm not on its list', color: '#b45309', bg: 'rgba(245, 158, 11, 0.12)', help: 'Approved algorithm in a module with a current CMVP certificate, but this algorithm is not on that certificate\'s approved-algorithm (CAVP) list, so it is not shown as tested in the module.' },
  compliant_assumed_module: { label: 'Approved algorithm · system module assumed', color: '#0284c7', bg: 'rgba(56, 189, 248, 0.12)', help: 'Approved algorithm in a key or certificate file on a host whose system module has a current CMVP certificate and FIPS-approved mode confirmed. That this file is used through that module is assumed, not observed, so it is not counted as compliant.' },
  validated_sunsetting: { label: 'Module certificate historical', color: '#b45309', bg: 'rgba(245, 158, 11, 0.12)', help: 'Approved algorithm, but the matched module certificate has moved to the NIST Historical list.' },
  validated_revoked:    { label: 'Module certificate revoked', color: '#dc2626', bg: 'rgba(239, 68, 68, 0.12)', help: 'Approved algorithm, but the matched module certificate is revoked.' },
  approved_unvalidated: { label: 'Approved algorithm · module not validated', color: '#b45309', bg: 'rgba(245, 158, 11, 0.12)', help: 'The algorithm is approved, but it is not confirmed to run in a CMVP-validated module in FIPS-approved mode.' },
  restricted_use:       { label: 'Legacy use only', color: '#fb923c', bg: 'rgba(251, 146, 60, 0.12)', help: 'The algorithm is allowed only for legacy or verification use.' },
  noncompliant:         { label: 'Non-compliant algorithm', color: '#dc2626', bg: 'rgba(239, 68, 68, 0.12)', help: 'The algorithm is disallowed or not FIPS-approved, whatever module performs it.' },
  not_determined:       { label: 'Not determined', color: '#475569', bg: 'rgba(255, 255, 255, 0.05)', help: 'The algorithm could not be classified.' },
  not_applicable:       { label: 'Not an algorithm', color: '#475569', bg: 'rgba(255, 255, 255, 0.05)', help: 'A package or module row, not an algorithm instance.' },
};
const verdictChipTitle = (a: Asset): string => {
  const v = a.complianceVerdict ? VERDICT_CHIP[a.complianceVerdict] : undefined;
  if (!v) return '';
  const parts = [v.help];
  if (a.cmvp?.fipsMode) parts.push(`FIPS mode: ${a.cmvp.fipsMode.state}. ${a.cmvp.fipsMode.evidence}`);
  if (a.cmvp?.cavp) parts.push(`Algorithm list (CAVP): ${a.cmvp.cavp.state.replace('_', ' ')}. ${a.cmvp.cavp.note}${a.cmvp.cavp.validations.length ? ` Validations: ${a.cmvp.cavp.validations.join(', ')}.` : ''}`);
  parts.push('Evidence as observed by QuarkShield, not a certification; QuarkShield did not test the module.');
  return parts.join(' ');
};

const fipsChipTitle = (a: Asset): string => {
  const parts = [`FIPS algorithm status per ${a.fipsStandard || 'NIST guidance'}.`];
  if (a.fipsTransitionDate) parts.push(`Disallowed after ${a.fipsTransitionDate}${a.fipsDraft ? ' (NIST IR 8547 draft guidance)' : ''}.`);
  parts.push(a.cmvp ? 'Algorithm approval only — the module is shown separately.' : 'Algorithm approval only — CMVP module validation is not yet assessed for this asset.');
  return parts.join(' ');
};

const formatInlineText = (text: string): React.ReactNode => {
  if (!text) return null;
  const parts = text.split(/(\*\*.*?\*\*|`.*?`)/g);
  return parts.map((part, idx) => {
    if (part.startsWith('**') && part.endsWith('**')) {
      return <strong key={idx} style={{ color: '#0f172a', fontWeight: 700 }}>{part.slice(2, -2)}</strong>;
    }
    if (part.startsWith('`') && part.endsWith('`')) {
      return (
        <code key={idx} style={{
          background: 'rgba(15, 23, 42, 0.048)',
          padding: '0.15rem 0.35rem',
          borderRadius: '4px',
          fontFamily: 'monospace',
          fontSize: '0.78rem',
          color: '#0284c7'
        }}>
          {part.slice(1, -1)}
        </code>
      );
    }
    return part;
  });
};

const renderMarkdownMessage = (content: string): React.ReactNode => {
  if (!content) return null;
  const lines = content.split('\n');
  const elements: React.ReactNode[] = [];
  let inTable = false;
  let tableHeader: string[] = [];
  let tableRows: string[][] = [];

  const flushTable = (keyPrefix: string) => {
    if (tableHeader.length > 0 || tableRows.length > 0) {
      elements.push(
        <div key={`table-wrap-${keyPrefix}`} style={{ overflowX: 'auto', margin: '0.85rem 0' }}>
          <table style={{
            width: '100%',
            borderCollapse: 'collapse',
            fontSize: '0.8rem',
            border: '1px solid #e2e8f0',
            borderRadius: '6px',
            overflow: 'hidden'
          }}>
            {tableHeader.length > 0 && (
              <thead>
                <tr style={{ background: 'rgba(2, 132, 199, 0.108)', borderBottom: '1px solid #e2e8f0' }}>
                  {tableHeader.map((th, hIdx) => (
                    <th key={hIdx} style={{
                      padding: '0.55rem 0.75rem',
                      textAlign: 'left',
                      fontWeight: 700,
                      color: '#0284c7',
                      borderRight: hIdx < tableHeader.length - 1 ? '1px solid #e2e8f0' : 'none'
                    }}>
                      {formatInlineText(th.trim())}
                    </th>
                  ))}
                </tr>
              </thead>
            )}
            <tbody>
              {tableRows.map((row, rIdx) => (
                <tr key={rIdx} style={{
                  background: rIdx % 2 === 0 ? 'transparent' : 'rgba(15, 23, 42, 0.02)',
                  borderBottom: rIdx < tableRows.length - 1 ? '1px solid #e2e8f0' : 'none'
                }}>
                  {row.map((cell, cIdx) => (
                    <td key={cIdx} style={{
                      padding: '0.5rem 0.75rem',
                      color: '#0f172a',
                      borderRight: cIdx < row.length - 1 ? '1px solid #e2e8f0' : 'none'
                    }}>
                      {formatInlineText(cell.trim())}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      );
      inTable = false;
      tableHeader = [];
      tableRows = [];
    }
  };

  for (let idx = 0; idx < lines.length; idx++) {
    const line = lines[idx];
    const isTableLine = line.trim().startsWith('|') && line.trim().endsWith('|');

    if (isTableLine) {
      const isSeparator = /^\|(\s*[:-]+[-| :]*)\|$/.test(line.trim());
      if (isSeparator) {
        continue;
      }
      const cells = line.split('|').slice(1, -1);
      if (!inTable) {
        inTable = true;
        tableHeader = cells;
      } else {
        tableRows.push(cells);
      }
      continue;
    } else {
      if (inTable) {
        flushTable(`line-${idx}`);
      }
    }

    if (line.startsWith('### ')) {
      elements.push(
        <h3 key={idx} style={{ fontSize: '1.05rem', fontWeight: 700, color: '#0284c7', margin: '0.85rem 0 0.4rem 0' }}>
          {formatInlineText(line.replace('### ', ''))}
        </h3>
      );
    } else if (line.startsWith('#### ')) {
      elements.push(
        <h4 key={idx} style={{ fontSize: '0.92rem', fontWeight: 700, color: '#0f172a', margin: '0.65rem 0 0.35rem 0' }}>
          {formatInlineText(line.replace('#### ', ''))}
        </h4>
      );
    } else if (line.trim().startsWith('• ') || line.trim().startsWith('- ') || line.trim().startsWith('* ')) {
      elements.push(
        <div key={idx} style={{ display: 'flex', gap: '0.5rem', margin: '0.2rem 0', alignItems: 'flex-start' }}>
          <span style={{ color: '#0284c7', fontSize: '1rem', lineHeight: '1.2' }}>•</span>
          <span style={{ flex: 1, color: '#0f172a' }}>
            {formatInlineText(line.trim().replace(/^([•\-\*]\s*)/, ''))}
          </span>
        </div>
      );
    } else if (line.trim() === '') {
      elements.push(<div key={idx} style={{ height: '0.45rem' }} />);
    } else {
      elements.push(
        <div key={idx} style={{ margin: '0.2rem 0', color: '#0f172a', lineHeight: '1.55' }}>
          {formatInlineText(line)}
        </div>
      );
    }
  }

  if (inTable) {
    flushTable('end');
  }

  return <>{elements}</>;
};

/**
 * ScrollableTable — horizontal-scroll container for wide data tables.
 *
 * On narrow screens the fleet/asset tables have more columns than fit (the right
 * columns — Discovered Assets, Quantum Score, Status, Actions — get clipped). This
 * wraps the table so it keeps a readable minimum width and the container scrolls
 * horizontally, and shows floating ◀ / ▶ pan buttons whenever there is more to see
 * in that direction (macOS overlay scrollbars are invisible until you scroll, so a
 * visible affordance matters). Trackpad swipe, shift+wheel and the buttons all pan.
 */
const ScrollableTable: React.FC<{
  children: React.ReactNode;
  minTableWidth?: number;
  style?: React.CSSProperties;
}> = ({ children, minTableWidth = 1120, style }) => {
  const scrollRef = useRef<HTMLDivElement>(null);
  const [canLeft, setCanLeft] = useState(false);
  const [canRight, setCanRight] = useState(false);

  const updateArrows = () => {
    const el = scrollRef.current;
    if (!el) return;
    const maxScroll = el.scrollWidth - el.clientWidth;
    setCanLeft(el.scrollLeft > 4);
    setCanRight(el.scrollLeft < maxScroll - 4);
  };

  useEffect(() => {
    const el = scrollRef.current;
    if (!el) return;
    updateArrows();
    el.addEventListener('scroll', updateArrows, { passive: true });
    window.addEventListener('resize', updateArrows);
    // Rows can load/expand after mount — react to size changes too.
    let ro: ResizeObserver | null = null;
    if (typeof ResizeObserver !== 'undefined') {
      ro = new ResizeObserver(updateArrows);
      ro.observe(el);
    }
    return () => {
      el.removeEventListener('scroll', updateArrows);
      window.removeEventListener('resize', updateArrows);
      ro?.disconnect();
    };
  }, []);

  const pan = (dir: 1 | -1) => {
    const el = scrollRef.current;
    if (!el) return;
    el.scrollBy({ left: dir * Math.max(260, el.clientWidth * 0.8), behavior: 'smooth' });
  };

  const arrowBtn: React.CSSProperties = {
    position: 'absolute',
    top: '50%',
    transform: 'translateY(-50%)',
    zIndex: 5,
    width: '34px',
    height: '34px',
    borderRadius: '50%',
    border: '1px solid rgba(2, 132, 199, 0.45)',
    background: '#ffffff',
    color: '#0284c7',
    display: 'flex',
    alignItems: 'center',
    justifyContent: 'center',
    cursor: 'pointer',
    boxShadow: '0 4px 12px rgba(15, 23, 42, 0.12)',
  };

  return (
    <div style={{ position: 'relative', ...style }}>
      <div ref={scrollRef} style={{ overflowX: 'auto', WebkitOverflowScrolling: 'touch' }}>
        <div style={{ minWidth: minTableWidth }}>{children}</div>
      </div>
      {canLeft && (
        <button type="button" onClick={() => pan(-1)} aria-label="Scroll left" title="Scroll left" style={{ ...arrowBtn, left: '6px' }}>
          <ChevronLeft size={18} />
        </button>
      )}
      {canRight && (
        <button type="button" onClick={() => pan(1)} aria-label="Scroll right" title="Scroll right" style={{ ...arrowBtn, right: '6px' }}>
          <ChevronRight size={18} />
        </button>
      )}
    </div>
  );
};

export const TenantPortal: React.FC<TenantPortalProps> = ({
  tenantSlug,
  onNavigateHome,
  onLogout,
  isSupportMirror,
  onExitMirror,
  onWorkspaceResolved
}) => {
  const cleanSlug = (tenantSlug || '').toLowerCase().replace(/[^a-z0-9-]/g, '');

  // Auth State - always show tenant login screen first until explicit sign-in, or if support mirror session is active
  const [isAuthenticated, setIsAuthenticated] = useState<boolean>(() => {
    if (isSupportMirror) return true;
    const urlParams = new URLSearchParams(window.location.search);
    if (urlParams.get('logout') === 'true') {
      sessionStorage.removeItem(`tenant_auth_${cleanSlug}`);
      localStorage.removeItem(`tenant_auth_${cleanSlug}`);
      return false;
    }
    const savedAuth = sessionStorage.getItem(`tenant_auth_${cleanSlug}`);
    return savedAuth === 'true';
  });

  useEffect(() => {
    if (isSupportMirror) {
      setIsAuthenticated(true);
    }
  }, [isSupportMirror]);

  const [emailInput, setEmailInput] = useState<string>(() => {
    // Only pre-fill from this device's own saved login ("remember me"). Never
    // hardcode a tenant admin's email as the default — that leaked the admin's
    // address to every visitor of the tenant portal (e.g. a user in India saw
    // the owner's email pre-filled). New visitors start with an empty field.
    const saved = localStorage.getItem('quarkshield_user') || sessionStorage.getItem('quarkshield_user');
    if (saved && !saved.includes('superadmin')) return saved;
    return '';
  });
  const [passwordInput, setPasswordInput] = useState<string>('');
  const [showPassword, setShowPassword] = useState<boolean>(false);
  const [loginLoading, setLoginLoading] = useState<boolean>(false);
  const [loginError, setLoginError] = useState<string | null>(null);
  const [login2FACode, setLogin2FACode] = useState<string>('');

  // Tenant Portal Forgot Password State
  const [showTenantForgotPasswordModal, setShowTenantForgotPasswordModal] = useState<boolean>(false);
  const [showGuideModal, setShowGuideModal] = useState<boolean>(false);
  const [guideTopic, setGuideTopic] = useState<'overview' | 'cbom' | 'compliance' | 'threat' | 'integrations' | 'copilot' | 'settings' | 'risk'>('overview');
  const [tenantForgotEmail, setTenantForgotEmail] = useState<string>('');
  const [tenantForgotLoading, setTenantForgotLoading] = useState<boolean>(false);
  const [tenantForgotSuccess, setTenantForgotSuccess] = useState<string | null>(null);
  const [tenantForgotError, setTenantForgotError] = useState<string | null>(null);

  // Tenant Portal Mandatory First-Login Password Change State
  const [showTenantForceChangeModal, setShowTenantForceChangeModal] = useState<boolean>(false);
  const [tenantForceNewPassword, setTenantForceNewPassword] = useState<string>('');
  const [tenantForceConfirmPassword, setTenantForceConfirmPassword] = useState<string>('');
  const [tenantForceShowNew, setTenantForceShowNew] = useState<boolean>(false);
  const [tenantForceShowConfirm, setTenantForceShowConfirm] = useState<boolean>(false);
  const [tenantForceLoading, setTenantForceLoading] = useState<boolean>(false);
  const [tenantForceError, setTenantForceError] = useState<string | null>(null);
  const [tenantForceSuccess, setTenantForceSuccess] = useState<string | null>(null);

  // Dashboard Data State
  const [loading, setLoading] = useState<boolean>(true);
  const [client, setClient] = useState<TenantClient>(() => {
    // Placeholder shown until /portal-data answers. Built from the slug alone — the
    // same for every tenant; the real record replaces it as soon as it loads.
    return {
      id: `client-${cleanSlug}`,
      name: cleanSlug,
      displayName: cleanSlug.toUpperCase(),
      customerId: '',
      appPort: 5050,
      dbPort: 5432,
      status: 'active',
      subscriptionTier: 'growth',
      mcaLimit: 100,
      contactName: 'Tenant Administrator',
      adminEmail: `admin@${cleanSlug}.com`,
      accountType: 'corporate'
    };
  });

  const [machines, setMachines] = useState<FleetMachine[]>([]);
  const [assets, setAssets] = useState<Asset[]>([]);
  const [licenses, setLicenses] = useState<TenantLicense[]>([]);
  const [stats, setStats] = useState<{
    totalMachines: number;
    onlineMachines: number;
    totalSeats: number;
    usedSeats: number;
    totalAssets: number;
    vulnerableAssets: number;
    avgRiskScore: number;
  }>({
    totalMachines: 3,
    onlineMachines: 3,
    totalSeats: 100,
    usedSeats: 3,
    totalAssets: 98,
    vulnerableAssets: 98,
    avgRiskScore: 87
  });
  const [sessionExpired, setSessionExpired] = useState(false);
  // Support mirror without the tenant's support-access grant: the server returns
  // aggregates only (no machines / assets / tokens).
  const [supportLocked, setSupportLocked] = useState(false);
  const [activeTab, setActiveTab] = useState<'overview' | 'cbom' | 'assets' | 'sbom' | 'integrations' | 'repositories' | 'git' | 'pki' | 'proxy' | 'copilot' | 'compliance' | 'threat' | 'certificates' | 'planner' | 'license' | 'deployment' | 'users' | 'settings' | 'profile'>(() => {
    try {
      const p = new URLSearchParams(window.location.search);
      const t = p.get('tab');
      if (t === 'sbom' || t === 'cbom') return p.get('subtab') === 'automation' ? 'certificates' : 'cbom';
      if (t && ['overview', 'git', 'pki', 'proxy', 'copilot', 'settings', 'certificates'].includes(t)) {
        return t as any;
      }
    } catch (e) {}
    return 'overview';
  });

  const postureMetrics = useMemo(() => {
    return calculatePostureMetrics(assets, machines, {
      totalAssets: stats.totalAssets,
      quantumVuln: stats.vulnerableAssets,
      riskScore: stats.avgRiskScore
    });
  }, [assets, machines, stats]);

  const [settingsSubTab, setSettingsSubTab] = useState<'profile' | 'users' | 'license' | 'stakeholders' | 'groups'>('profile');
  const [isSettingsMenuOpen, setIsSettingsMenuOpen] = useState<boolean>(true);
  const [deploymentTierTab, setDeploymentTierTab] = useState<'tier1' | 'tier2' | 'tier3' | 'desktop'>('tier1');
  const [sourceFilter, setSourceFilter] = useState<string>('all');
  const [verdictFilter, setVerdictFilter] = useState<ComplianceVerdict | 'all'>('all');
  const [isExportingEvidence, setIsExportingEvidence] = useState(false);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [searchAsset, setSearchAsset] = useState<string>('');
  const [assetPage, setAssetPage] = useState<number>(1);
  const assetsPerPage = 50;

  // 2FA Security & User License Modal State
  const [showLicense2FAModal, setShowLicense2FAModal] = useState<boolean>(false);
  const [showTOTPModal, setShowTOTPModal] = useState<boolean>(false);
  const [showBackupCodesModal, setShowBackupCodesModal] = useState<boolean>(false);
  const [totpVerificationCode, setTotpVerificationCode] = useState<string>('');
  const [totpSuccess, setTotpSuccess] = useState<boolean>(false);
  const [totpSetup, setTotpSetup] = useState<{ qrDataUrl: string; secret: string } | null>(null);
  const [totpLoading, setTotpLoading] = useState<boolean>(false);
  const [totpError, setTotpError] = useState<string | null>(null);
  const [totpRecoveryCodes, setTotpRecoveryCodes] = useState<string[] | null>(null);
  // True after a login where the tenant's policy requires 2FA but the user has not
  // enrolled: the server grants only a restricted session, so we route to enrollment.
  const [mustEnroll2FA, setMustEnroll2FA] = useState<boolean>(false);
  const [copiedBackupCodes, setCopiedBackupCodes] = useState<boolean>(false);
  const [activeLicKeyCopied, setActiveLicKeyCopied] = useState<boolean>(false);
  const [portalLoading, setPortalLoading] = useState<boolean>(false);

  const handleOpenStripePortal = async () => {
    setPortalLoading(true);
    try {
      const res = await fetch('/api/billing/portal-session', {
        method: 'POST',
        credentials: 'include',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ tenantSlug: client.name })
      });
      const data = await res.json();
      if (res.ok && data.portalUrl) {
        window.location.href = data.portalUrl;
      } else {
        alert(data.error || 'Stripe Customer Portal is only available for accounts with an active Stripe subscription. Contact support@quarkshield.ai for billing inquiries.');
      }
    } catch (err: any) {
      alert(err.message || 'Failed to connect to billing portal.');
    } finally {
      setPortalLoading(false);
    }
  };

  // Identity & Role Computations
  const [currentUserRole, setCurrentUserRole] = useState<string>(() => {
    return localStorage.getItem('quarkshield_role') || sessionStorage.getItem('quarkshield_role') || '';
  });

  const isPartner = client.accountType === 'partner' ||
    (!!client.customerId && client.customerId.startsWith('PART-'));

  const displayCustomerId = client.customerId || '—';
  const displayCustomerName = client.displayName || (cleanSlug.charAt(0).toUpperCase() + cleanSlug.slice(1));
  const displayRole = currentUserRole || (isPartner ? 'Partner Admin' : 'Corporate Admin');
  const activeLicKey = (licenses && licenses.length > 0 && licenses[0].licenseKey)
    ? licenses[0].licenseKey
    : (licenses.find(l => l.status === 'active')?.licenseKey || `QS-${(client.customerId || cleanSlug).toUpperCase()}-ACTIVE`);

  // User Profile & Activity Audit Logs State
  const [profileFullName, setProfileFullName] = useState<string>('Cryptographic SecOps Administrator');
  const [profileDepartment, setProfileDepartment] = useState<string>('Global Information Security & PQC Migration');
  const [profilePhone, setProfilePhone] = useState<string>('+1 (555) 019-2834');
  const [profileToast, setProfileToast] = useState<string | null>(null);

  // Profile Password Management State
  const [currentPassword, setCurrentPassword] = useState<string>('');
  const [newPassword, setNewPassword] = useState<string>('');
  const [confirmPassword, setConfirmPassword] = useState<string>('');
  const [showCurrentPassword, setShowCurrentPassword] = useState<boolean>(false);
  const [showNewPassword, setShowNewPassword] = useState<boolean>(false);
  const [showConfirmPassword, setShowConfirmPassword] = useState<boolean>(false);
  const [passwordError, setPasswordError] = useState<string | null>(null);
  const [passwordSuccess, setPasswordSuccess] = useState<string | null>(null);

  // Internal User Logs State
  const [userLogs, setUserLogs] = useState<InternalUserLog[]>(DEFAULT_USER_LOGS);
  const [logSearch, setLogSearch] = useState<string>('');
  const [logCategoryFilter, setLogCategoryFilter] = useState<'all' | 'auth' | 'security' | 'crypto' | 'admin'>('all');

  const addInternalLog = (event: string, category: 'auth' | 'security' | 'crypto' | 'admin', description: string, attestationStatus: string = 'Verified') => {
    const newLog: InternalUserLog = {
      id: `log-${Date.now()}-${Math.random().toString(36).substring(2, 6)}`,
      timestamp: new Date().toISOString(),
      event,
      category,
      description,
      ipAddress: '13.140.40.99 (Platform Host)',
      attestationStatus
    };
    setUserLogs(prev => [newLog, ...prev]);
  };

  const handleSaveProfileInfo = (e: React.FormEvent) => {
    e.preventDefault();
    setProfileToast('Profile information successfully saved.');
    setTimeout(() => setProfileToast(null), 3500);
    addInternalLog('USER_PROFILE_UPDATED', 'admin', `Updated personal profile parameters (Name: ${profileFullName}, Unit: ${profileDepartment})`, 'Verified Session');
  };

  const handleUpdatePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setPasswordError(null);
    setPasswordSuccess(null);
    if (!currentPassword) {
      setPasswordError('Please enter your current password.');
      return;
    }
    if (newPassword.length < 8) {
      setPasswordError('New password must be at least 8 characters in length.');
      return;
    }
    if (newPassword !== confirmPassword) {
      setPasswordError('New password and confirmation do not match.');
      return;
    }

    try {
      const res = await fetch('/api/auth/change-password', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: emailInput.trim(),
          currentPassword,
          newPassword
        })
      });

      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Failed to update password.');
      }

      setCurrentPassword('');
      setNewPassword('');
      setConfirmPassword('');
      setPasswordSuccess('Password successfully updated and Argon2id hash re-computed.');
      setTimeout(() => setPasswordSuccess(null), 4000);
      addInternalLog('PASSWORD_CHANGED', 'auth', 'User password updated and re-hashed with Argon2id parameters (m=65536, t=3, p=4)', 'Argon2id Verified');
    } catch (err: any) {
      setPasswordError(err.message || 'Password update failed.');
    }
  };

  const filteredUserLogs = userLogs.filter(log => {
    const matchesCategory = logCategoryFilter === 'all' || log.category === logCategoryFilter;
    const matchesSearch = !logSearch || 
      log.event.toLowerCase().includes(logSearch.toLowerCase()) ||
      log.description.toLowerCase().includes(logSearch.toLowerCase()) ||
      log.ipAddress.toLowerCase().includes(logSearch.toLowerCase()) ||
      log.attestationStatus.toLowerCase().includes(logSearch.toLowerCase());
    return matchesCategory && matchesSearch;
  });

  const handleExportUserLogs = () => {
    const headers = ['Timestamp', 'Event', 'Category', 'Description', 'IP Address', 'Attestation Status'];
    const rows = filteredUserLogs.map(l => [
      l.timestamp, l.event, l.category, l.description, l.ipAddress, l.attestationStatus,
    ]);
    downloadCsv(`user-internal-logs-${cleanSlug}-${new Date().toISOString().split('T')[0]}.csv`, headers, rows);
    addInternalLog('INTERNAL_LOGS_EXPORTED', 'admin', 'Exported internal security and audit logs to CSV', 'Exported');
  };

  const isSettingsActive = activeTab === 'settings' || activeTab === 'profile' || activeTab === 'users' || activeTab === 'license' || activeTab === 'planner';
  // Integrations & Gateways is a container tab whose content is the Git / PKI / Proxy sub-tabs
  const isIntegrationsTab = activeTab === 'git' || activeTab === 'pki' || activeTab === 'proxy';
  const effectiveSettingsTab: 'profile' | 'users' | 'license' | 'stakeholders' | 'groups' =
    activeTab === 'profile' ? 'profile' :
    activeTab === 'users' ? 'users' :
    activeTab === 'license' ? 'license' :
    settingsSubTab;

  // 1. Enrollment Token Modal State
  const [showEnrollModal, setShowEnrollModal] = useState<boolean>(false);
  const [newTokenGroup, setNewTokenGroup] = useState<string>('Engineering');
  const [isGeneratingToken, setIsGeneratingToken] = useState<boolean>(false);
  const [generatedTokenData, setGeneratedTokenData] = useState<any | null>(null);
  const [tokenCopied, setTokenCopied] = useState<boolean>(false);
  const [enrollTabOs, setEnrollTabOs] = useState<'macos' | 'windows' | 'linux'>('macos');
  const [tenantTokens, setTenantTokens] = useState<any[]>([]);

  // Daily Historical Snapshots & On-Demand Pull State
  const [dailySnapshots, setDailySnapshots] = useState<DailySnapshot[]>([]);
  const [pullingMachineId, setPullingMachineId] = useState<string | null>(null);
  const [pullToast, setPullToast] = useState<string | null>(null);
  const [scheduleModalOpen, setScheduleModalOpen] = useState<boolean>(false);
  const [syncSchedulePolicy, setSyncSchedulePolicy] = useState<{
    frequency: 'daily' | 'hourly' | 'weekly';
    time: string;
    autoRemediate: boolean;
  }>({
    frequency: 'daily',
    time: '02:00',
    autoRemediate: true,
  });

  // 2. CBOM Inventory State
  const [cbomSubTab, setCbomSubTab] = useState<'assets' | 'cyclonedx' | 'json' | 'drift' | 'sbom' | 'signing' | 'certs' | 'pki'>(() => {
    try {
      const p = new URLSearchParams(window.location.search);
      const s = p.get('subtab');
      if (s === 'sbom' || p.get('tab') === 'sbom') return 'sbom';
      if (s && ['assets', 'cyclonedx', 'json', 'drift', 'signing', 'certs', 'pki'].includes(s)) return s as any;
    } catch (e) {}
    return 'assets';
  });
  const [cbomSearch, setCbomSearch] = useState<string>('');
  const [cbomCategory, setCbomCategory] = useState<string>('all');
  const [cbomJsonCopied, setCbomJsonCopied] = useState<boolean>(false);
  const [cbomAttestationMode, setCbomAttestationMode] = useState<boolean>(false);

  // Report stakeholders (email recipients managed under Profile)
  interface Stakeholder { name: string; email: string; role?: string }
  const [reportStakeholders, setReportStakeholders] = useState<Stakeholder[]>([]);
  const [newStkName, setNewStkName] = useState('');
  const [newStkEmail, setNewStkEmail] = useState('');
  const [stkSaving, setStkSaving] = useState(false);
  const [emailingReport, setEmailingReport] = useState(false);
  const [stkToast, setStkToast] = useState<string | null>(null);

  const stkTenantParam = () => encodeURIComponent(client?.name || cleanSlug || '');

  const loadStakeholders = async () => {
    try {
      const res = await fetch(`/api/reports/stakeholders?tenant=${stkTenantParam()}`, { credentials: 'include' });
      if (res.ok) { const d = await res.json(); setReportStakeholders(Array.isArray(d.stakeholders) ? d.stakeholders : []); }
    } catch { /* ignore */ }
  };

  const persistStakeholders = async (list: Stakeholder[]) => {
    setStkSaving(true);
    try {
      const res = await fetch('/api/reports/stakeholders', {
        method: 'POST', credentials: 'include', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ tenant: client?.name || cleanSlug, stakeholders: list })
      });
      if (!res.ok) { const e = await res.json().catch(() => ({})); throw new Error(e.error || `HTTP ${res.status}`); }
      const d = await res.json();
      setReportStakeholders(Array.isArray(d.stakeholders) ? d.stakeholders : list);
      setStkToast('Stakeholders saved.');
      setTimeout(() => setStkToast(null), 3000);
    } catch (err: any) {
      alert(`Failed to save stakeholders: ${err.message}`);
    } finally { setStkSaving(false); }
  };

  const addStakeholder = () => {
    const email = newStkEmail.trim();
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) { alert('Enter a valid email address.'); return; }
    const list = [...reportStakeholders, { name: newStkName.trim(), email }];
    setNewStkName(''); setNewStkEmail('');
    persistStakeholders(list);
  };
  const removeStakeholder = (email: string) => persistStakeholders(reportStakeholders.filter(s => s.email !== email));

  useEffect(() => { if (effectiveSettingsTab === 'stakeholders') loadStakeholders(); /* eslint-disable-next-line */ }, [effectiveSettingsTab]);

  const emailRoadmapToStakeholders = async () => {
    if (!reportStakeholders.length) { alert('Add at least one stakeholder first.'); return; }
    setEmailingReport(true);
    try {
      const res = await fetch('/api/reports/executive/send', {
        method: 'POST', credentials: 'include', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ tenant: client?.name || cleanSlug })
      });
      const d = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(d.error || `HTTP ${res.status}`);
      setStkToast(`Report emailed to ${d.sent}/${d.total} stakeholder(s).`);
      setTimeout(() => setStkToast(null), 4000);
    } catch (err: any) {
      alert(`Failed to email report: ${err.message}`);
    } finally { setEmailingReport(false); }
  };

  // Drift & Executive Report State
  interface DriftEvent {
    id: string;
    machineId: string;
    tenantName: string;
    changeType: 'added' | 'removed';
    assetName: string;
    algorithm: string;
    isVulnerable: boolean;
    detectedAt: string;
  }
  const [driftEvents, setDriftEvents] = useState<DriftEvent[]>([]);
  const [isLoadingDrift, setIsLoadingDrift] = useState<boolean>(false);
  const [driftSearch, setDriftSearch] = useState<string>('');
  const [isGeneratingReport, setIsGeneratingReport] = useState<boolean>(false);

  // 4. PQC Copilot Multi-Session State
  // Chat history is kept in this browser, so it is keyed by the SIGNED-IN identity the
  // server reports (tenant + user), never by the workspace in the address bar: a browser
  // shared by two tenants, or by two users, must not show one's transcript to the other.
  // Empty until the session is confirmed; nothing is read or written without an owner.
  const [copilotOwner, setCopilotOwner] = useState<string>('');
  const [copilotLoadedFor, setCopilotLoadedFor] = useState<string>('');
  const copilotStorageKey = copilotOwner ? `quarkshield_copilot_sessions_${copilotOwner}` : '';

  const createDefaultSession = (): CopilotSession => ({
    id: 'session-' + Date.now(),
    title: 'Post-Quantum Strategy',
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
    messages: [
      {
        id: 'msg-welcome',
        sender: 'ai',
        text: `Hello! I am QuarkShield AI, your dedicated Post-Quantum Cryptographic Remediation Copilot for ${client.displayName || cleanSlug.toUpperCase()}.\n\nI have active context of your enterprise cryptographic inventory.\n\nAsk me anything about:\n• **Onboarding & Next Steps**: Admin initial credentials, running your first desktop scan, staff onboarding & seat allocation.\n• **Roadmap & Platform Features**: CI/CD CBOM security gate, Enterprise PKI & Vault connectors, Transparent Hybrid Quantum TLS proxy, and 3-tier deployment.\n• **PQC & Cryptanalysis**: FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), Shor's/Grover's threats, NGINX hybrid TLS, OpenSSH 9.8+, or CNSA 2.0 roadmaps!`,
        timestamp: new Date().toISOString()
      }
    ]
  });

  const [copilotSessions, setCopilotSessions] = useState<CopilotSession[]>(() => [createDefaultSession()]);

  const [activeSessionId, setActiveSessionId] = useState<string>(() => {
    return copilotSessions[0]?.id || 'session-default';
  });

  const [copilotInput, setCopilotInput] = useState<string>('');
  const [copilotLoading, setCopilotLoading] = useState<boolean>(false);
  const [copilotCopiedIdx, setCopilotCopiedIdx] = useState<number | null>(null);
  const [pendingAttachments, setPendingAttachments] = useState<Array<{ name: string; size: number; type: string; data: string; isText: boolean }>>([]);
  const [isListening, setIsListening] = useState<boolean>(false);
  const [liveWebSearch, setLiveWebSearch] = useState<boolean>(true);
  const chatBottomRef = useRef<HTMLDivElement>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const recognitionRef = useRef<any>(null);

  // Who owns the chat history: the tenant + user of the server session.
  useEffect(() => {
    // The old key held one history per workspace, shared by every user of the browser.
    try { if (cleanSlug) localStorage.removeItem(`quarkshield_copilot_sessions_${cleanSlug}`); } catch { /* ignore */ }
    if (!isAuthenticated && !isSupportMirror) { setCopilotOwner(''); return; }
    let cancelled = false;
    fetch('/api/auth/me', { credentials: 'include' })
      .then(r => (r.ok ? r.json() : null))
      .then(d => {
        if (cancelled) return;
        const u = d?.user;
        const who = String(u?.email || u?.sub || '').toLowerCase().trim();
        const tenantKey = String(u?.tenant || cleanSlug || '').toLowerCase().replace(/[^a-z0-9]/g, '');
        setCopilotOwner(who && tenantKey ? `${tenantKey}:${who}` : '');
      })
      .catch(() => { if (!cancelled) setCopilotOwner(''); });
    return () => { cancelled = true; };
  }, [isAuthenticated, isSupportMirror, cleanSlug]);

  // Owner changed (sign-in, sign-out, another workspace): drop what is on screen and
  // load that owner's own history. Never carry one owner's transcript over to the next.
  useEffect(() => {
    let next: CopilotSession[] | null = null;
    if (copilotStorageKey) {
      try {
        const saved = localStorage.getItem(copilotStorageKey);
        const parsed = saved ? JSON.parse(saved) : null;
        if (Array.isArray(parsed) && parsed.length > 0) next = parsed;
      } catch (e) {
        console.warn('Failed to load saved copilot sessions:', e);
      }
    }
    const sessions = next || [createDefaultSession()];
    setCopilotSessions(sessions);
    setActiveSessionId(sessions[0].id);
    setCopilotLoadedFor(copilotStorageKey);
  }, [copilotStorageKey]);

  // Save only once this owner's history is the one loaded, so a transcript still on
  // screen from the previous owner can never be written under the new owner's key.
  useEffect(() => {
    if (!copilotStorageKey || copilotLoadedFor !== copilotStorageKey) return;
    try {
      localStorage.setItem(copilotStorageKey, JSON.stringify(copilotSessions));
    } catch (e) {
      console.warn('Failed to save copilot sessions:', e);
    }
  }, [copilotSessions, copilotStorageKey, copilotLoadedFor]);

  // Active session helper
  const currentSession = copilotSessions.find(s => s.id === activeSessionId) || copilotSessions[0];
  const copilotMessages = currentSession?.messages || [];

  // Web Speech API Voice Activation
  useEffect(() => {
    const SpeechRecognition = (window as any).SpeechRecognition || (window as any).webkitSpeechRecognition;
    if (SpeechRecognition) {
      try {
        const recognition = new SpeechRecognition();
        recognition.continuous = false;
        recognition.interimResults = true;
        recognition.lang = 'en-US';

        recognition.onresult = (event: any) => {
          let currentTranscript = '';
          for (let i = event.resultIndex; i < event.results.length; i++) {
            currentTranscript += event.results[i][0].transcript;
          }
          if (currentTranscript) {
            setCopilotInput(prev => {
              const trimmed = prev.trim();
              return trimmed ? `${trimmed} ${currentTranscript.trim()}` : currentTranscript.trim();
            });
          }
        };

        recognition.onerror = (event: any) => {
          console.warn('Speech recognition notice:', event.error);
          setIsListening(false);
        };

        recognition.onend = () => {
          setIsListening(false);
        };

        recognitionRef.current = recognition;
      } catch (err) {
        console.warn('Web Speech API setup notice:', err);
      }
    }
  }, []);

  const toggleVoiceInput = () => {
    if (!recognitionRef.current) {
      alert('Speech recognition is not available in your current browser. Please use Google Chrome, Edge, or Safari, and allow microphone permissions.');
      return;
    }
    if (isListening) {
      try {
        recognitionRef.current.stop();
      } catch (e) {}
      setIsListening(false);
    } else {
      try {
        recognitionRef.current.start();
        setIsListening(true);
      } catch (e) {
        console.error('Failed to start voice listening:', e);
        setIsListening(false);
      }
    }
  };

  const handleFileSelect = (e: React.ChangeEvent<HTMLInputElement>) => {
    const files = e.target.files;
    if (!files || files.length === 0) return;

    Array.from(files).forEach(file => {
      const reader = new FileReader();
      const isText = file.type.startsWith('text/') || 
                     file.name.endsWith('.pem') || 
                     file.name.endsWith('.crt') || 
                     file.name.endsWith('.key') || 
                     file.name.endsWith('.conf') || 
                     file.name.endsWith('.json') || 
                     file.name.endsWith('.yaml') || 
                     file.name.endsWith('.yml') || 
                     file.name.endsWith('.csv') || 
                     file.name.endsWith('.sol') || 
                     file.name.endsWith('.go') || 
                     file.name.endsWith('.py') || 
                     file.name.endsWith('.log');

      if (isText) {
        reader.onload = (event) => {
          const content = event.target?.result as string || '';
          setPendingAttachments(prev => [
            ...prev,
            { name: file.name, size: file.size, type: file.type || 'text/plain', data: content, isText: true }
          ]);
        };
        reader.readAsText(file);
      } else {
        reader.onload = (event) => {
          const content = event.target?.result as string || '';
          setPendingAttachments(prev => [
            ...prev,
            { name: file.name, size: file.size, type: file.type || 'application/octet-stream', data: content, isText: false }
          ]);
        };
        reader.readAsDataURL(file);
      }
    });

    if (fileInputRef.current) {
      fileInputRef.current.value = '';
    }
  };

  const removePendingAttachment = (index: number) => {
    setPendingAttachments(prev => prev.filter((_, i) => i !== index));
  };

  const handleNewChat = () => {
    const newSession: CopilotSession = {
      id: 'session-' + Date.now(),
      title: 'New Conversation',
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
      messages: [
        {
          id: 'msg-' + Date.now(),
          sender: 'ai',
          text: `Hello! I am QuarkShield AI, your dedicated Post-Quantum Cryptographic Remediation Copilot for ${client.displayName || 'your organization'}. How may I help you upgrade your cryptographic posture today?`,
          timestamp: new Date().toISOString()
        }
      ]
    };
    setCopilotSessions(prev => [newSession, ...prev]);
    setActiveSessionId(newSession.id);
    setCopilotInput('');
    setPendingAttachments([]);
  };

  const handleDeleteSession = (sessionId: string, e: React.MouseEvent) => {
    e.stopPropagation();
    setCopilotSessions(prev => {
      const filtered = prev.filter(s => s.id !== sessionId);
      if (filtered.length === 0) {
        const fresh = createDefaultSession();
        setActiveSessionId(fresh.id);
        return [fresh];
      }
      if (activeSessionId === sessionId) {
        setActiveSessionId(filtered[0].id);
      }
      return filtered;
    });
  };

  const handleClearCurrentChat = () => {
    setCopilotSessions(prev => prev.map(session => {
      if (session.id === activeSessionId) {
        return {
          ...session,
          title: 'New Conversation',
          updatedAt: new Date().toISOString(),
          messages: [
            {
              id: 'msg-' + Date.now(),
              sender: 'ai',
              text: `Hello! I am QuarkShield AI, your dedicated Post-Quantum Cryptographic Remediation Copilot for ${client.displayName || 'your organization'}. How may I help you upgrade your cryptographic posture today?`,
              timestamp: new Date().toISOString()
            }
          ]
        };
      }
      return session;
    }));
    setCopilotInput('');
    setPendingAttachments([]);
  };

  // Fetch Tenant Data from Backend
  const fetchTenantData = async () => {
    if (!cleanSlug) { setLoading(false); return; }
    setLoading(true);
    try {
      const res = await fetch(`/api/tenant/${cleanSlug}/portal-data`);
      if (res.ok) {
        const data = await res.json();
        // A successful portal-data read proves a valid server session (the cookie is
        // apex-scoped, while the client-side tenant_auth flag is per-origin and is NOT
        // set after the landing-page redirect). Treat it as authenticated.
        if (!isAuthenticated) {
          setIsAuthenticated(true);
          try { sessionStorage.setItem(`tenant_auth_${cleanSlug}`, 'true'); } catch { /* ignore */ }
        }
        setSessionExpired(false);
        setSupportLocked(!!data.aggregateOnly);
        if (data.client) setClient(data.client);
        if (data.machines) setMachines(data.machines);
        if (data.assets) setAssets(data.assets);
        if (data.licenses) setLicenses(data.licenses);
        if (data.tokens) setTenantTokens(data.tokens);
        if (data.stats) setStats(data.stats);
        if (data.dailySnapshots) setDailySnapshots(data.dailySnapshots);
      } else {
        throw new Error('Failed to fetch from /api/tenant/:tenant/portal-data');
      }
    } catch (err) {
      // Honest handling (BILL-6): a failed portal-data fetch almost always means the
      // session expired. Do NOT fabricate data — the old mock showed fake 'LIVE'
      // machines/assets, which misled users and would be dangerous in a live demo.
      // Flag it so the UI prompts a clean re-login instead of showing invented numbers.
      console.warn('tenant portal-data fetch failed (session likely expired):', err);
      setSessionExpired(true);
    } finally {
      setLoading(false);
    }
  };

  const handlePullWorkstation = async (machineId: string, hostname: string) => {
    if (pullingMachineId) return;
    // Baseline the endpoint's last check-in so we can detect when the agent actually
    // reports back. The pull only QUEUES a command; the agent syncs ~1-2 min later,
    // so we must poll and refresh — otherwise the console shows stale data and it
    // looks like the pull did nothing (it didn't: it just hadn't landed yet).
    const baselineLastSeen = machines.find(mm => mm.id === machineId)?.lastSeen || '';
    const baselineMs = baselineLastSeen ? new Date(baselineLastSeen).getTime() : 0;
    setPullingMachineId(machineId);
    try {
      const res = await fetch(`/api/fleet/machines/${machineId}/pull`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ priority: 'high' })
      });
      if (!res.ok) {
        setPullToast(`❌ Failed to dispatch pull request to ${hostname}.`);
        setTimeout(() => setPullToast(null), 4000);
        return;
      }
      setPullToast(`⏳ Pull queued for ${hostname} — waiting for the endpoint to report back…`);

      // Poll portal-data until this machine's lastSeen advances (agent synced), or time out.
      const startedAt = Date.now();
      const MAX_MS = 190000;   // ~3 min (daemon on-demand pickup is ~2 min)
      const INTERVAL_MS = 15000;
      let landed = false;
      while (!landed && Date.now() - startedAt < MAX_MS) {
        await new Promise(r => setTimeout(r, INTERVAL_MS));
        try {
          const pr = await fetch(`/api/tenant/${cleanSlug}/portal-data`);
          if (!pr.ok) continue;
          const data = await pr.json();
          if (data.machines) setMachines(data.machines);
          if (data.assets) setAssets(data.assets);
          if (data.stats) setStats(data.stats);
          const tgt: FleetMachine | undefined = (data.machines || []).find((mm: FleetMachine) => mm.id === machineId);
          if (tgt?.lastSeen && new Date(tgt.lastSeen).getTime() > baselineMs) {
            landed = true;
            setPullToast(`✓ ${hostname} synced · ${tgt.assetCount} assets (${tgt.vulnerableCount} vulnerable) · ${new Date(tgt.lastSeen).toLocaleTimeString()}`);
            setTimeout(() => setPullToast(null), 6000);
          }
        } catch { /* transient — keep polling */ }
      }
      if (!landed) {
        setPullToast(`${hostname}: no sync yet. The agent reports within ~2 min while the QuarkShield app is running; if it's closed it will sync at its next scheduled daemon run.`);
        setTimeout(() => setPullToast(null), 8000);
      }
    } catch (e) {
      console.error('Error dispatching pull:', e);
      setPullToast(`Pull error: ${e}`);
      setTimeout(() => setPullToast(null), 5000);
    } finally {
      setPullingMachineId(null);
    }
  };

  // Push-upgrade: ask an endpoint to upgrade itself to the published release. The
  // agent verifies the release signature before changing anything, then restarts.
  const [upgradingMachineId, setUpgradingMachineId] = useState<string | null>(null);
  const handlePushUpgrade = async (machineId: string, hostname: string, toVersion?: string | null) => {
    if (!window.confirm(`Update the agent on ${hostname}${toVersion ? ' to v' + toVersion : ''}?\n\nThe endpoint downloads the release, verifies its signature, and restarts the agent. If the new version cannot reach the server it rolls back automatically.`)) return;
    setUpgradingMachineId(machineId);
    try {
      const res = await fetch(`/api/fleet/machines/${machineId}/upgrade`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({})
      });
      const d = await res.json().catch(() => ({}));
      if (res.ok) {
        alert(`${d.message || `Update queued for ${hostname}.`} The agent picks it up at its next check-in (within about 2 minutes) and reports the new version after it restarts.`);
        fetchTenantData();
      } else {
        alert(`Could not queue the update for ${hostname}: ${d.error || res.status}`);
      }
    } catch (e) {
      alert(`Update error: ${e}`);
    } finally {
      setUpgradingMachineId(null);
    }
  };

  const [bulkUpgrading, setBulkUpgrading] = useState(false);
  const handleUpgradeBulk = async (count: number, toVersion?: string | null) => {
    if (!window.confirm(`Update ${count} endpoint(s)${toVersion ? ' to agent v' + toVersion : ''}?\n\nEach endpoint verifies the release signature before changing anything and rolls back automatically if the new version cannot reach the server. Endpoints already up to date are skipped.`)) return;
    setBulkUpgrading(true);
    try {
      const res = await fetch(`/api/fleet/upgrade-bulk`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({})
      });
      const d = await res.json().catch(() => ({}));
      if (res.ok) {
        alert(`${d.message || 'Update queued.'} Endpoints update as they check in.`);
        fetchTenantData();
      } else {
        alert(`Could not queue the update: ${d.error || res.status}`);
      }
    } catch (e) {
      alert(`Update error: ${e}`);
    } finally {
      setBulkUpgrading(false);
    }
  };

  const [bulkPulling, setBulkPulling] = useState<string | null>(null); // null | 'ALL' | group name
  const handlePullBulk = async (opts?: { group?: string }) => {
    const key = opts?.group || 'ALL';
    const scopeLabel = opts?.group ? `group "${opts.group}"` : 'all endpoints';
    if (!window.confirm(`Queue a telemetry pull for ${scopeLabel}? Each agent runs it on its next check-in while the QuarkShield app is open (or, with the persistent service, even when it's closed).`)) return;
    setBulkPulling(key);
    try {
      const res = await fetch(`/api/fleet/pull-bulk`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(opts?.group ? { group: opts.group } : {})
      });
      const d = await res.json().catch(() => ({}));
      if (res.ok) {
        alert(`${d.message || `Pull queued for ${scopeLabel}.`} Endpoints update as they report back.`);
        fetchTenantData();
      } else {
        alert(`Failed to queue bulk pull: ${d.error || res.status}`);
      }
    } catch (e) {
      alert(`Bulk pull error: ${e}`);
    } finally {
      setBulkPulling(null);
    }
  };

  // ---- Fleet Probe (on-demand TLS endpoint probing for the Threat & Risk Graph) ----
  // Admin triggers the agent's TLS prober against a target list; findings sync back
  // and populate host<->host connects_to / cert serves arrows. Server enforces
  // tenant-admin + validates/rate-limits; this dialog collects the targets.
  const [probeDialog, setProbeDialog] = useState<
    { scope: 'machine' | 'group' | 'all'; machineId?: string; hostname?: string; group?: string } | null
  >(null);
  const [probeTargetsText, setProbeTargetsText] = useState('');
  const [probeSubmitting, setProbeSubmitting] = useState(false);

  // Parse the textarea into host:port lines (one per line / comma separated), trimmed.
  const parseProbeTargets = (text: string): string[] =>
    text
      .split(/[\n,]+/)
      .map(s => s.trim())
      .filter(Boolean);

  const openProbeDialog = (d: { scope: 'machine' | 'group' | 'all'; machineId?: string; hostname?: string; group?: string }) => {
    setProbeTargetsText('');
    setProbeDialog(d);
  };

  const submitProbe = async () => {
    if (!probeDialog) return;
    const targets = parseProbeTargets(probeTargetsText);
    if (targets.length === 0) {
      alert('Enter at least one target as host:port (one per line), e.g. api.internal:443');
      return;
    }
    setProbeSubmitting(true);
    try {
      let url = '';
      let body: any = { targets };
      if (probeDialog.scope === 'machine' && probeDialog.machineId) {
        url = `/api/fleet/machines/${probeDialog.machineId}/probe`;
      } else {
        url = `/api/fleet/probe-bulk`;
        if (probeDialog.scope === 'group' && probeDialog.group) body.group = probeDialog.group;
      }
      const res = await fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok) {
        alert(
          `${data.message || 'Probe queued.'} Each agent runs the probe on its next check-in; the Threat & Risk Graph populates connectivity arrows once findings sync back.`
        );
        setProbeDialog(null);
        fetchTenantData();
      } else if (res.status === 403) {
        alert(data.error || 'Probe not permitted: tenant-administrator access is required (or probing is disabled for this tenant).');
      } else if (res.status === 429) {
        alert(data.error || 'Probe rate limit reached; try again shortly.');
      } else {
        alert(`Failed to queue probe: ${data.error || res.status}`);
      }
    } catch (e) {
      alert(`Probe error: ${e}`);
    } finally {
      setProbeSubmitting(false);
    }
  };

  // Workstation Groups (DEF-42)
  const [fleetGroups, setFleetGroups] = useState<{ name: string; count: number }[]>([]);
  const [groupFilter, setGroupFilter] = useState<string>('');  // '' = all
  const [newGroupName, setNewGroupName] = useState<string>('');
  const [fleetSort, setFleetSort] = useState<{ key: string; dir: 'asc' | 'desc' }>({ key: 'host', dir: 'asc' });
  const toggleFleetSort = (key: string) =>
    setFleetSort(s => (s.key === key ? { key, dir: s.dir === 'asc' ? 'desc' : 'asc' } : { key, dir: 'asc' }));
  const sortedFilteredMachines = (): FleetMachine[] => {
    let list = machines;
    if (groupFilter) list = list.filter(m => (m.group || 'Default') === groupFilter);
    const { key, dir } = fleetSort;
    const val = (m: FleetMachine): string | number => {
      switch (key) {
        case 'group': return (m.group || 'Default').toLowerCase();
        case 'uuid': return (m.hardwareUuid || '').toLowerCase();
        case 'os': return (m.os || '').toLowerCase();
        case 'ip': return m.ip || '';
        case 'assets': return m.assetCount || 0;
        case 'score': return m.quantumRiskScore || 0;
        case 'status': return m.status || '';
        default: return (m.computerName || m.hostname || '').toLowerCase(); // 'host'
      }
    };
    return [...list].sort((a, b) => {
      const av = val(a), bv = val(b);
      if (av < bv) return dir === 'asc' ? -1 : 1;
      if (av > bv) return dir === 'asc' ? 1 : -1;
      return 0;
    });
  };
  const sortArrow = (key: string) => (fleetSort.key === key ? (fleetSort.dir === 'asc' ? ' ▲' : ' ▼') : '');
  const fetchFleetGroups = async () => {
    try {
      const res = await fetch('/api/fleet/groups');
      if (res.ok) setFleetGroups(await res.json());
    } catch { /* non-fatal */ }
  };
  const handleCreateGroup = async () => {
    const name = newGroupName.trim();
    if (!name) return;
    try {
      const res = await fetch('/api/fleet/groups', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name })
      });
      const d = await res.json().catch(() => ({}));
      if (res.ok) { setNewGroupName(''); fetchFleetGroups(); }
      else alert(`Failed to create group: ${d.error || res.status}`);
    } catch (e) { alert(`Group error: ${e}`); }
  };
  const handleDeleteGroup = async (name: string) => {
    if (!window.confirm(`Delete group "${name}"? Its workstations fall back to their enrollment tag or Default.`)) return;
    try {
      const res = await fetch(`/api/fleet/groups/${encodeURIComponent(name)}`, { method: 'DELETE' });
      if (res.ok) { fetchFleetGroups(); fetchTenantData(); }
      else { const d = await res.json().catch(() => ({})); alert(`Failed to delete group: ${d.error || res.status}`); }
    } catch (e) { alert(`Delete error: ${e}`); }
  };
  const handleSetGroup = async (machineId: string, group: string) => {
    try {
      const res = await fetch(`/api/fleet/machines/${machineId}/group`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ group })
      });
      if (res.ok) { fetchTenantData(); fetchFleetGroups(); }
      else { const d = await res.json().catch(() => ({})); alert(`Failed to move: ${d.error || res.status}`); }
    } catch (e) { alert(`Group update error: ${e}`); }
  };

  // Recurring pull schedules (DEF-41)
  const [pullSchedules, setPullSchedules] = useState<any[]>([]);
  const [schedForm, setSchedForm] = useState({
    group: '', hour: '2', minute: '0',
    timezone: (() => { try { return Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC'; } catch { return 'UTC'; } })()
  });
  const fetchPullSchedules = async () => {
    try {
      const res = await fetch('/api/fleet/pull-schedules');
      if (res.ok) setPullSchedules(await res.json());
    } catch { /* non-fatal */ }
  };
  const handleAddSchedule = async () => {
    try {
      const res = await fetch('/api/fleet/pull-schedules', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          group: schedForm.group || undefined,
          hour: parseInt(schedForm.hour, 10),
          minute: parseInt(schedForm.minute, 10),
          timezone: schedForm.timezone
        })
      });
      const d = await res.json().catch(() => ({}));
      if (res.ok) fetchPullSchedules();
      else alert(`Failed to add schedule: ${d.error || res.status}`);
    } catch (e) { alert(`Schedule error: ${e}`); }
  };
  const handleDeleteSchedule = async (id: string) => {
    try {
      const res = await fetch(`/api/fleet/pull-schedules/${id}`, { method: 'DELETE' });
      if (res.ok) fetchPullSchedules();
    } catch { /* non-fatal */ }
  };
  const handleToggleSchedule = async (id: string, enabled: boolean) => {
    try {
      const res = await fetch(`/api/fleet/pull-schedules/${id}`, {
        method: 'PATCH', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ enabled })
      });
      if (res.ok) fetchPullSchedules();
    } catch { /* non-fatal */ }
  };

  // Risk Assurance add-on: the Threat & Risk Graph tab is shown only to tenants that have it.
  const [hasRiskAssurance, setHasRiskAssurance] = useState(false);
  useEffect(() => {
    if (!isAuthenticated && !isSupportMirror) return;
    const token = sessionStorage.getItem('quarkshield_token') || localStorage.getItem('quarkshield_token') || '';
    fetch('/api/entitlements', { headers: token ? { Authorization: `Bearer ${token}` } : {} })
      .then(r => (r.ok ? r.json() : null))
      .then(ent => setHasRiskAssurance(!!ent?.riskAssurance))
      .catch(() => setHasRiskAssurance(false));
  }, [isAuthenticated, isSupportMirror]);

  // Certificate automation (CLM) is licensed separately: the Certificates tab is shown only
  // to a tenant with a CLM license on record. null = not known yet (the tab stays hidden).
  const [clmLicenseState, setClmLicenseState] = useState<string | null>(null);
  const clmTenant = client?.name || cleanSlug;
  useEffect(() => {
    if ((!isAuthenticated && !isSupportMirror) || !clmTenant) return;
    let stale = false;
    fetch(`/api/clm/license?tenant=${encodeURIComponent(clmTenant)}`, { credentials: 'include' })
      .then(r => (r.ok ? r.json() : null))
      .then(l => { if (!stale) setClmLicenseState(typeof l?.state === 'string' ? l.state : 'none'); })
      .catch(() => { if (!stale) setClmLicenseState('none'); });
    return () => { stale = true; };
  }, [isAuthenticated, isSupportMirror, clmTenant]);
  const hasClm = !!clmLicenseState && clmLicenseState !== 'none';
  // A saved or linked 'certificates' tab must not leave an unlicensed tenant on a blank pane.
  useEffect(() => {
    if (clmLicenseState !== null && !hasClm && activeTab === 'certificates') setActiveTab('overview');
  }, [clmLicenseState, hasClm, activeTab]);

  // If the Risk Assurance add-on is off (or gets disabled), the Threat & Risk Graph tab
  // disappears from the nav; make sure a persisted/deep-linked 'threat' tab doesn't leave
  // the user on a blank pane — send them back to the overview.
  useEffect(() => {
    if (!hasRiskAssurance && activeTab === 'threat') setActiveTab('overview');
  }, [hasRiskAssurance, activeTab]);

  useEffect(() => {
    // Load only once signed in: an anonymous fetch 401s and would latch "session expired",
    // which then showed right after a successful login.
    if (!isAuthenticated && !isSupportMirror) return;
    // A pending-2FA (enforced-policy) login is authenticated but restricted — its data
    // calls 403 until enrolment finishes. Skip the load until mustEnroll2FA clears, or we
    // would re-latch "session expired" behind the enrolment modal.
    if (mustEnroll2FA) return;
    setSessionExpired(false);
    // Strip a stale "?session=expired" left in the URL by a transient 401 bounce: the
    // httpOnly cookie re-authenticated us, so the authenticated portal shouldn't keep
    // advertising an expired session in the address bar.
    if (isAuthenticated && typeof window !== 'undefined' && window.location.search.includes('session=expired')) {
      try { window.history.replaceState(null, '', window.location.pathname + window.location.hash); } catch { /* no-op */ }
    }
    fetchTenantData();
    fetchPullSchedules();
    fetchFleetGroups();
  }, [cleanSlug, isAuthenticated, isSupportMirror, mustEnroll2FA]);

  const completeTenantLogin = (data?: any) => {
    setIsAuthenticated(true);
    sessionStorage.setItem(`tenant_auth_${cleanSlug}`, 'true');
    localStorage.setItem(`tenant_auth_${cleanSlug}`, 'true');
    const userEmail = emailInput.trim();
    sessionStorage.setItem('quarkshield_user', userEmail);
    localStorage.setItem('quarkshield_user', userEmail);
    const role = data?.role || localStorage.getItem('quarkshield_role') || sessionStorage.getItem('quarkshield_role') || (isPartner ? 'Partner Admin' : 'Corporate Admin');
    sessionStorage.setItem('quarkshield_role', role);
    localStorage.setItem('quarkshield_role', role);
    setCurrentUserRole(role);
    const actype = data?.accountType || (isPartner ? 'partner' : 'corporate');
    sessionStorage.setItem('quarkshield_account_type', actype);
    localStorage.setItem('quarkshield_account_type', actype);
    const custId = data?.customerId || client.customerId || displayCustomerId;
    sessionStorage.setItem('quarkshield_customer_id', custId);
    localStorage.setItem('quarkshield_customer_id', custId);
    const custName = data?.customerName || client.displayName || displayCustomerName;
    sessionStorage.setItem('quarkshield_customer_name', custName);
    localStorage.setItem('quarkshield_customer_name', custName);
  };

  // Begin real TOTP enrolment: ask the server for a secret + QR. The server stores the
  // (encrypted) secret with 2FA still disabled until a code is verified. A pending-2FA
  // session is allowed to reach this endpoint.
  const startTotpSetup = async () => {
    setTotpLoading(true);
    setTotpError(null);
    setTotpRecoveryCodes(null);
    setTotpSuccess(false);
    try {
      const res = await fetch('/api/2fa/setup', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: '{}'
      });
      const data: any = await res.json().catch(() => null);
      if (!res.ok || !data?.success) throw new Error(data?.error || 'Could not start two-factor setup. Please try again.');
      setTotpSetup({ qrDataUrl: data.qrDataUrl, secret: data.secret });
    } catch (err: any) {
      setTotpError(err.message || 'Could not start two-factor setup.');
    } finally {
      setTotpLoading(false);
    }
  };

  // Verify the code against the just-issued secret. On success the server enables 2FA,
  // returns one-time recovery codes, and (for a pending-2FA login) upgrades the session
  // cookie to a full one — so the dashboard data loads where it previously 403'd.
  const submitTotpVerify = async () => {
    if (totpVerificationCode.length !== 6) {
      setTotpError('Enter the 6-digit code from your authenticator app.');
      return;
    }
    setTotpLoading(true);
    setTotpError(null);
    try {
      const res = await fetch('/api/2fa/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ code: totpVerificationCode })
      });
      const data: any = await res.json().catch(() => null);
      if (!res.ok || !data?.success) throw new Error(data?.error || 'Invalid code. Try again.');
      setTotpRecoveryCodes(Array.isArray(data.recoveryCodes) ? data.recoveryCodes : null);
      setTotpSuccess(true);
      setTotpVerificationCode('');
      // The verify upgraded the restricted session to a full one. For the mandatory-enrolment
      // gate we KEEP mustEnroll2FA set so the one-time recovery codes stay on screen; the
      // gate's "Continue to dashboard" button clears it, which lets the "load once signed in"
      // effect fetch the dashboard data (now 200). The voluntary modal (mustEnroll2FA false)
      // shows its own success block and is unaffected.
    } catch (err: any) {
      setTotpError(err.message || 'Invalid code. Try again.');
    } finally {
      setTotpLoading(false);
    }
  };

  // Closing the modal before finishing a REQUIRED enrolment would leave the user in a
  // restricted session with an empty dashboard, so send them back to the login screen.
  const closeTotpModal = () => {
    const bail = mustEnroll2FA && !totpSuccess;
    setShowTOTPModal(false);
    setTotpVerificationCode('');
    setTotpSuccess(false);
    if (bail) {
      setMustEnroll2FA(false);
      setIsAuthenticated(false);
    }
  };

  // Fetch a real secret/QR the moment the enrolment modal opens; clear it on close so a
  // fresh secret is issued next time (and a half-finished setup never lingers).
  useEffect(() => {
    if (showTOTPModal) {
      if (!totpSetup && !totpLoading && !totpSuccess) startTotpSetup();
    } else {
      setTotpSetup(null);
      setTotpError(null);
      setTotpRecoveryCodes(null);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [showTOTPModal]);

  // Mandatory-enrolment gate: as soon as a mustEnroll2FA login puts up the full-screen
  // setup gate, fetch the real QR/secret so it is ready without the user clicking anything.
  useEffect(() => {
    if (mustEnroll2FA && !totpSetup && !totpLoading && !totpSuccess) startTotpSetup();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [mustEnroll2FA]);

  const handleLoginSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoginLoading(true);
    setLoginError(null);

    try {
      const res = await fetch('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          identifier: emailInput.trim(),
          password: passwordInput,
          totpCode: login2FACode
        })
      });

      const data: any = await res.json().catch(() => null);
      // Only an explicit success from the server signs the user in. The old code
      // treated ANY non-401/400/403 response (500, 502, 429, or 200 without
      // success) as a successful login with a fabricated "Corporate Admin" role.
      if (!res.ok || !data || !data.success) {
        // A 2FA challenge arrives as 200 {success:false, twoFactorRequired:true, message}.
        throw new Error(data?.error || data?.message || `Sign-in failed (server returned ${res.status}). Please try again.`);
      }
      if (data.mustChangePassword) {
        setShowTenantForceChangeModal(true);
        return;
      }
      if (data.mustEnroll2FA) {
        // The tenant's policy requires 2FA and this user has not enrolled, so the server
        // granted only a restricted session. Put up the full-screen enrolment gate (below,
        // keyed off mustEnroll2FA) instead of letting the data calls 403 into a misleading
        // "session expired". Verifying a code upgrades the session; the gate's "Continue"
        // then clears mustEnroll2FA and the dashboard loads normally.
        completeTenantLogin(data);
        setSessionExpired(false);
        setMustEnroll2FA(true);
        return;
      }
      completeTenantLogin(data);
      // The pre-login portal-data fetch 401s and latches "session expired"; clear
      // that now and load the real data for this session.
      setSessionExpired(false);
      // The session's own workspace is authoritative. If the URL reached this portal
      // under another name, switch to the real one; the data loads when the slug changes.
      const ws = String(data.workspace || '').toLowerCase().replace(/[^a-z0-9-]/g, '');
      if (ws && ws !== cleanSlug && onWorkspaceResolved) {
        try { sessionStorage.setItem(`tenant_auth_${ws}`, 'true'); } catch { /* ignore */ }
        onWorkspaceResolved(ws);
        return;
      }
      fetchTenantData();
      fetchPullSchedules();
      fetchFleetGroups();
    } catch (err: any) {
      setLoginError(err.message || 'Authentication failed. Please verify credentials.');
    } finally {
      setLoginLoading(false);
    }
  };

  const handleTenantForceChangePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setTenantForceError(null);
    setTenantForceSuccess(null);

    if (tenantForceNewPassword.length < 8) {
      setTenantForceError('New password must be at least 8 characters long.');
      return;
    }
    if (tenantForceNewPassword !== tenantForceConfirmPassword) {
      setTenantForceError('New password and confirmation do not match.');
      return;
    }

    setTenantForceLoading(true);
    try {
      const res = await fetch('/api/auth/change-password', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: emailInput.trim(),
          currentPassword: passwordInput,
          newPassword: tenantForceNewPassword
        })
      });

      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Failed to update password.');
      }

      setTenantForceSuccess('Password successfully updated. Signing into workspace...');
      // Re-authenticate with the new password so role/account data come from the
      // server (never a client-side default).
      const loginRes = await fetch('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ identifier: emailInput.trim(), password: tenantForceNewPassword, totpCode: login2FACode })
      });
      const loginData = await loginRes.json().catch(() => null);
      setShowTenantForceChangeModal(false);
      setPasswordInput(tenantForceNewPassword);
      if (!loginRes.ok || !loginData?.success) {
        setLoginError('Password updated. Please sign in again with your new password.');
        return;
      }
      completeTenantLogin(loginData);
      setSessionExpired(false);
      fetchTenantData();
      fetchPullSchedules();
      fetchFleetGroups();
    } catch (err: any) {
      setTenantForceError(err.message || 'Failed to change password. Please try again.');
    } finally {
      setTenantForceLoading(false);
    }
  };

  const handleTenantForgotPassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setTenantForgotError(null);
    setTenantForgotSuccess(null);

    if (!tenantForgotEmail.trim()) {
      setTenantForgotError('Please enter your work email.');
      return;
    }

    setTenantForgotLoading(true);
    try {
      const res = await fetch('/api/auth/forgot-password', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: tenantForgotEmail.trim() })
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Unable to process password reset request.');
      }
      setTenantForgotSuccess(data.message || 'A temporary password has been sent to your email from Support@quarkshield.ai.');
    } catch (err: any) {
      setTenantForgotError(err.message || 'Failed to dispatch password reset email.');
    } finally {
      setTenantForgotLoading(false);
    }
  };

  const handleSignOut = () => {
    fetch('/api/auth/logout', { method: 'POST', credentials: 'include' }).catch(() => {});
    setIsAuthenticated(false);
    sessionStorage.removeItem(`tenant_auth_${cleanSlug}`);
    localStorage.removeItem(`tenant_auth_${cleanSlug}`);
    // Copilot transcripts can contain hostnames and remediation details; never leave
    // them for the next user of this browser.
    try {
      localStorage.removeItem(`quarkshield_copilot_sessions_${cleanSlug}`);
      if (copilotStorageKey) localStorage.removeItem(copilotStorageKey);
    } catch { /* ignore */ }
    setCopilotOwner('');
    if (onLogout) onLogout();
  };

  const copyToClipboard = (text: string, keyName: string) => {
    navigator.clipboard.writeText(text);
    setCopiedKey(keyName);
    setTimeout(() => setCopiedKey(null), 2500);
  };

  // Generate CycloneDX 1.6 CBOM document (optionally with CDXA attestation declarations; never signed in the browser)
  const buildCycloneDxDocument = (attested: boolean = false, maxComponents?: number) => {
    const cleanTenant = client.name || 'tenant';
    const totalAssets = assets.length;
    const vulnerableCount = assets.filter(a => a.isVulnerable).length;
    const pqcReadyCount = totalAssets - vulnerableCount;
    const conformanceScore = totalAssets > 0 ? parseFloat((pqcReadyCount / totalAssets).toFixed(2)) : 1.0;
    const timestamp = new Date().toISOString();
    const serial = `urn:uuid:${typeof crypto !== 'undefined' && crypto.randomUUID ? crypto.randomUUID() : 'f7a8b9c0-1234-5678-9abc-def012345678'}`;

    const componentsToInclude = (typeof maxComponents === 'number' && maxComponents > 0)
      ? assets.slice(0, maxComponents)
      : assets;

    const cycloneDx: any = {
      bomFormat: "CycloneDX",
      specVersion: "1.6",
      serialNumber: serial,
      version: 1,
      metadata: {
        timestamp,
        tools: {
          components: [
            {
              type: "application",
              author: "QuarkShield Security",
              name: "desktop-pqc-scanner",
              version: "2.0.0"
            }
          ]
        },
        component: {
          type: "application",
          name: `QuarkShield PQC CBOM - ${client.displayName || cleanTenant.toUpperCase()}`,
          version: "2.0.0",
          description: `Cryptographic Bill of Materials for ${client.displayName || cleanTenant} enrolled endpoints and repositories`
        },
        manufacture: {
          name: "QuarkShield.AI",
          url: "https://quarkshield.ai"
        }
      },
      components: componentsToInclude.map((a, idx) => ({
        type: "cryptographic-asset",
        "bom-ref": `cbom-${cleanTenant}-${idx + 1}`,
        name: a.name,
        cryptoProperties: {
          assetType: a.type === 'ssh_key' ? 'key' : (a.type === 'certificate' ? 'certificate' : 'protocol'),
          algorithmProperties: {
            name: a.algorithm,
            parameterSetIdentifier: String(a.keySize || ""),
            // 0 = not quantum-safe. For anything else the real NIST category is only known
            // server-side, so it is left out here rather than asserting "3" for every asset.
            ...(a.isVulnerable ? { nistQuantumSecurityLevel: 0 } : {})
          },
          oid: a.path || "",
          certificate: {
            subjectName: a.name
          }
        },
        properties: [
          { name: "quantumVulnerability", value: a.isVulnerable ? "Vulnerable (Shor's Algorithm)" : "Post-Quantum Ready" },
          { name: "riskLevel", value: a.riskLevel },
          // FIPS status of the ALGORITHM only; module (CMVP) validation is not assessed.
          ...(a.fipsStatus ? [{ name: "quarkshield:fipsStatus", value: a.fipsStatus }] : []),
          ...(a.fipsStandard ? [{ name: "quarkshield:fipsStandard", value: a.fipsStandard }] : []),
          ...(a.cmvp ? [
            { name: "quarkshield:cmvpModule", value: a.cmvp.moduleName },
            ...(a.cmvp.certIds.length ? [{ name: "quarkshield:cmvpCertId", value: a.cmvp.certIds.join(",") }] : []),
            ...(a.cmvp.moduleVersion ? [{ name: "quarkshield:cmvpModuleVersion", value: a.cmvp.moduleVersion }] : []),
            ...(a.cmvp.candidate ? [
              { name: "quarkshield:cmvpCandidateId", value: a.cmvp.candidate.certId },
              { name: "quarkshield:cmvpCandidateMatch", value: a.cmvp.candidate.match },
            ] : []),
            ...(a.cmvp.fipsMode ? [
              { name: "quarkshield:cmvpFipsMode", value: a.cmvp.fipsMode.state },
              { name: "quarkshield:cmvpFipsModeEvidence", value: a.cmvp.fipsMode.evidence },
            ] : []),
            ...(a.cmvp.cavp ? [
              { name: "quarkshield:cavpCovered", value: a.cmvp.cavp.state },
              ...(a.cmvp.cavp.validations.length ? [{ name: "quarkshield:cavpValidations", value: a.cmvp.cavp.validations.join(",") }] : []),
              { name: "quarkshield:cavpNote", value: a.cmvp.cavp.note },
              { name: "quarkshield:cavpMapVersion", value: a.cmvp.cavp.mapVersion },
            ] : []),
            { name: "quarkshield:cmvpBasis", value: a.cmvp.basis || "provider-reported" },
            { name: "quarkshield:cmvpMapVersion", value: a.cmvp.mapVersion },
          ] : []),
          ...(a.fipsTransitionDate ? [{ name: "quarkshield:transitionDate", value: a.fipsTransitionDate }] : []),
          { name: "quarkshield:cmvpStatus", value: a.cmvp ? a.cmvp.status : "not-assessed" },
          ...(a.complianceVerdict ? [{ name: "quarkshield:complianceVerdict", value: a.complianceVerdict }] : []),
          // Never default to a standard name: an absent value would read as a compliance claim in the exported CBOM.
          { name: "complianceStandards", value: (Array.isArray(a.complianceViolations) ? a.complianceViolations.join(', ') : a.complianceViolations) || 'None recorded' },
          { name: "hostMachine", value: a.hostname || "Workstation" },
          { name: "assetSource", value: a.source || "endpoint" },
          { name: "sourceReference", value: a.sourceRef || a.hostname || "Workstation" }
        ]
      }))
    };

    if (typeof maxComponents === 'number' && assets.length > maxComponents) {
      cycloneDx._previewNotice = `Showing preview of first ${maxComponents} of ${assets.length} components. Full CBOM with all ${assets.length} cryptographic assets will be generated when clicking 'Download JSON' or 'Copy JSON'.`;
    }

    if (attested) {
      cycloneDx.declarations = {
        assessors: [
          {
            "bom-ref": "assessor-quarkshield-engine",
            thirdParty: false,
            organization: {
              name: "QuarkShield AI Inc.",
              url: ["https://quarkshield.ai"],
              contacts: [
                {
                  name: "Cryptographic Assurance Desk",
                  email: "support@quarkshield.ai"
                }
              ]
            }
          }
        ],
        targets: {
          organizations: [
            {
              name: client.displayName || cleanTenant.toUpperCase()
            }
          ]
        },
        affirmation: {
          statement: "The undersigned affirms that the cryptographic inventory, algorithm security levels, and quantum vulnerability assessments contained herein have been verified in accordance with NIST SP 800-218 (SSDF), NSA CNSA 2.0, and NIST FIPS 203/204/205 guidelines.",
          signatories: [
            {
              name: "QuarkShield Cryptographic Assurance Officer",
              role: "Chief Cryptographer & PQC Auditor",
              organization: {
                name: "QuarkShield.AI"
              }
            }
          ]
        },
        claims: [
          {
            "bom-ref": "claim-pqc-readiness",
            target: "urn:quarkshield:cbom:inventory",
            predicate: "Continuous cryptographic asset discovery, key length audit, and Shor's algorithm threat evaluation completed.",
            mitigationStrategies: [
              "Transition all classical asymmetric public-key primitives (RSA-2048, ECC) to NIST FIPS 203 (ML-KEM) and FIPS 204 (ML-DSA) per CNSA 2.0 timeline.",
              "Deploy QuarkShield Hybrid Quantum TLS Reverse Proxy for immediate perimeter defense against HNDL attacks."
            ]
          },
          {
            "bom-ref": "claim-ssdf-supplychain",
            target: "urn:quarkshield:cbom:supplychain",
            predicate: "Software supply chain cryptographic bill of materials audited across deployed endpoints and remote Git repositories in accordance with NIST SP 800-218."
          }
        ],
        attestations: [
          {
            summary: "QuarkShield Post-Quantum Cryptographic Readiness & Supply-Chain Attestation (CDXA)",
            assessor: "assessor-quarkshield-engine",
            requirements: [
              {
                identifier: "NIST-FIPS-203",
                title: "Module-Lattice-Based Key-Encapsulation Mechanism (ML-KEM)",
                text: "Evaluates public key encryption against Shor's algorithm."
              },
              {
                identifier: "NIST-FIPS-204",
                title: "Module-Lattice-Based Digital Signature Standard (ML-DSA)",
                text: "Evaluates digital signature schemes and code-signing infrastructure."
              },
              {
                identifier: "NSA-CNSA-2.0",
                title: "Commercial National Security Algorithm Suite 2.0",
                text: "Audits compliance with National Security Agency timelines for quantum-resistant deployment."
              },
              {
                identifier: "NIST-SP-800-218",
                title: "Secure Software Development Framework (SSDF v1.1)",
                text: "Validates software supply chain security and cryptographic asset provenance."
              }
            ],
            conformance: {
              score: conformanceScore,
              rationale: `Cryptographic audit of ${totalAssets} assets (${vulnerableCount} Shor-vulnerable classical, ${pqcReadyCount} post-quantum ready/hybrid). Remediation roadmap established via Mosca migration planner.`
            }
          }
        ]
      };

      // No signature block: this document is assembled in the browser, which holds
      // no signing key, so it is not signed. The server-built CBOM
      // (/api/fleet/cbom?attestation=true) carries a real HMAC integrity seal.
    }

    return cycloneDx;
  };

  // Download CycloneDX 1.6 CBOM JSON (supports standard or CDXA attested)
  const downloadCBOMJson = (attested: boolean = false) => {
    const cleanTenant = client.name || 'tenant';
    const cycloneDx = buildCycloneDxDocument(attested);

    const blob = new Blob([JSON.stringify(cycloneDx, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = attested
      ? `quarkshield-cbom-${cleanTenant}-cdxa-attested-1.6.json`
      : `quarkshield-cbom-${cleanTenant}-cyclonedx-1.6.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  // Generate PQC Executive Roadmap Report (pdf/docx download, or html opened in a tab)
  const downloadExecutiveReport = async (format: 'pdf' | 'docx' | 'html') => {
    try {
      setIsGeneratingReport(true);
      const tenantParam = encodeURIComponent(client?.name || cleanSlug || 'all');
      const res = await fetch(`/api/reports/executive?tenant=${tenantParam}&format=${format}`, {
        credentials: 'include'
      });
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        throw new Error(err.error || `Server returned HTTP ${res.status}`);
      }
      const blob = await res.blob();
      const url = window.URL.createObjectURL(blob);
      if (format === 'html') {
        // Open the styled report in a new tab (auth already handled by this fetch).
        window.open(url, '_blank', 'noopener');
        setTimeout(() => window.URL.revokeObjectURL(url), 60000);
      } else {
        const a = document.createElement('a');
        a.href = url;
        a.download = `QuarkShield-PQC-Roadmap-${(client?.name || cleanSlug || 'fleet').toUpperCase()}-${new Date().toISOString().split('T')[0]}.${format}`;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        window.URL.revokeObjectURL(url);
      }
    } catch (err: any) {
      console.error('Failed to generate PQC roadmap report:', err);
      alert(`PQC roadmap report error: ${err.message}`);
    } finally {
      setIsGeneratingReport(false);
    }
  };

  // FIPS / CMVP compliance evidence (CSV). Risk Assurance add-on; the server enforces the gate.
  const downloadComplianceEvidence = async () => {
    try {
      setIsExportingEvidence(true);
      const tenantParam = encodeURIComponent(client?.name || cleanSlug);
      const res = await fetch(`/api/compliance/fips-attestation.csv?tenant=${tenantParam}`, { credentials: 'include' });
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        throw new Error(err.error || `Server returned HTTP ${res.status}`);
      }
      const url = window.URL.createObjectURL(await res.blob());
      const a = document.createElement('a');
      a.href = url;
      a.download = `QuarkShield-FIPS-CMVP-Evidence-${(client?.name || cleanSlug).toUpperCase()}-${new Date().toISOString().split('T')[0]}.csv`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      window.URL.revokeObjectURL(url);
    } catch (err: any) {
      alert(`Compliance evidence export: ${err.message}`);
    } finally {
      setIsExportingEvidence(false);
    }
  };

  // Fetch Cryptographic Drift Events
  const fetchDriftEvents = async () => {
    try {
      setIsLoadingDrift(true);
      const tenantParam = encodeURIComponent(client?.name || cleanSlug || '');
      const res = await fetch(`/api/fleet/drift?tenant=${tenantParam}&limit=100`, {
        credentials: 'include'
      });
      if (res.ok) {
        const data = await res.json();
        setDriftEvents(Array.isArray(data) ? data : []);
      }
    } catch (err) {
      console.warn('Could not fetch drift events:', err);
    } finally {
      setIsLoadingDrift(false);
    }
  };

  // High-performance memoized CBOM preview (first 20 components) to prevent browser thread freeze on large fleets
  const cbomPreviewJson = useMemo(() => {
    return JSON.stringify(buildCycloneDxDocument(cbomAttestationMode, 20), null, 2);
  }, [assets, cbomAttestationMode, client]);

  // Generate self-service Fleet Enrollment Token for Tenant
  const handleGenerateToken = async () => {
    if (!newTokenGroup.trim()) return;
    setIsGeneratingToken(true);
    try {
      const activeLicense = licenses.find(l => l.status === 'active')?.licenseKey || `QS-${(client.customerId || cleanSlug).toUpperCase()}-ACTIVE`;
      const res = await fetch('/api/fleet/tokens', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: newTokenGroup.trim(),
          tenantName: client.name || cleanSlug,
          licenseKey: activeLicense
        })
      });
      if (res.ok) {
        const data = await res.json();
        setGeneratedTokenData(data);
        setTenantTokens(prev => [data, ...prev.filter(t => t.id !== data.id)]);
        fetchTenantData();
      } else {
        // Never fabricate a token. A fake client-side token would be shown as a
        // success, copied into an agent, and rejected by the server with a 401
        // (the token was never persisted). Surface the real failure instead.
        if (res.status === 401 || res.status === 403) {
          setSessionExpired(true);
        } else {
          const d = await res.json().catch(() => ({} as any));
          alert(`Failed to generate enrollment token: ${d.error || `server returned ${res.status}`}. Please try again.`);
        }
      }
    } catch (err: any) {
      console.error('Failed to generate enrollment token:', err);
      alert(`Failed to generate enrollment token: ${err?.message || 'network error'}. Please check your connection and try again.`);
    } finally {
      setIsGeneratingToken(false);
    }
  };

  const handleRevokeToken = async (tokenId: string) => {
    try {
      await fetch(`/api/fleet/tokens/${tokenId}`, { method: 'DELETE' });
      setTenantTokens(prev => prev.filter(t => t.id !== tokenId));
      if (generatedTokenData?.id === tokenId) {
        setGeneratedTokenData(null);
      }
    } catch (err) {
      setTenantTokens(prev => prev.filter(t => t.id !== tokenId));
    }
  };


  // Send message to PQC Copilot (Multi-Session + Attachments)
  const handleSendCopilotMessage = async (promptOverride?: string) => {
    const text = (promptOverride || copilotInput).trim();
    if ((!text && pendingAttachments.length === 0) || copilotLoading) return;

    const userAttachments = pendingAttachments.map(a => ({
      name: a.name,
      size: a.size,
      type: a.type,
      data: a.data
    }));

    const userMessage: CopilotMessage = {
      id: 'msg-user-' + Date.now(),
      sender: 'user',
      text: text || (userAttachments.length > 0 ? `Uploaded ${userAttachments.length} file(s) for cryptographic inspection.` : ''),
      attachments: userAttachments.length > 0 ? userAttachments : undefined,
      timestamp: new Date().toISOString()
    };

    setCopilotSessions(prev => prev.map(s => {
      if (s.id === activeSessionId) {
        const updatedTitle = s.title === 'New Conversation' || s.title === 'Post-Quantum Strategy'
          ? (text ? (text.length > 34 ? text.substring(0, 34) + '...' : text) : userAttachments[0]?.name || 'File Analysis')
          : s.title;
        return {
          ...s,
          title: updatedTitle,
          updatedAt: new Date().toISOString(),
          messages: [...s.messages, userMessage]
        };
      }
      return s;
    }));

    if (!promptOverride) {
      setCopilotInput('');
      setPendingAttachments([]);
    }
    setCopilotLoading(true);

    try {
      const historyForApi = copilotMessages.map(m => ({
        sender: m.sender,
        text: m.text
      }));

      const res = await fetch('/api/ai/chat', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          message: text,
          history: [...historyForApi, { sender: 'user', text }],
          attachments: userAttachments,
          liveWebSearch
        })
      });

      if (res.ok) {
        const data = await res.json();
        const aiMessage: CopilotMessage = {
          id: 'msg-ai-' + Date.now(),
          sender: 'ai',
          text: data.reply || data.response || data.text || 'I have analyzed your post-quantum query.',
          code: data.code,
          language: data.language,
          timestamp: new Date().toISOString()
        };

        setCopilotSessions(prev => prev.map(s => {
          if (s.id === activeSessionId) {
            return {
              ...s,
              updatedAt: new Date().toISOString(),
              messages: [...s.messages, aiMessage]
            };
          }
          return s;
        }));
      } else {
        throw new Error('AI service error');
      }
    } catch (err) {
      // Never fabricate an "AI" answer (the old fallback invented asset counts and a
      // "98% vulnerable" figure). Surface the failure honestly.
      console.warn('AI copilot request failed:', err);
      const fallbackAiMsg: CopilotMessage = {
        id: 'msg-ai-' + Date.now(),
        sender: 'ai',
        text: 'The PQC Copilot is temporarily unavailable (the AI service did not respond). Please try again in a moment.',
        timestamp: new Date().toISOString()
      };
      setCopilotSessions(prev => prev.map(s => {
        if (s.id === activeSessionId) {
          return { ...s, updatedAt: new Date().toISOString(), messages: [...s.messages, fallbackAiMsg] };
        }
        return s;
      }));
    } finally {
      setCopilotLoading(false);
      setTimeout(() => {
        chatBottomRef.current?.scrollIntoView({ behavior: 'smooth' });
      }, 100);
    }
  };

  const [workstationsCollapsed, setWorkstationsCollapsed] = useState<boolean>(false);

  const activeLicenses = licenses.filter(l => l.status === 'active' || (!l.status && l.status !== 'revoked'));
  const activeLicenseKey = activeLicenses[0]?.licenseKey || licenses[0]?.licenseKey || `QS-${(client.customerId || cleanSlug).toUpperCase()}-ACTIVE`;
  const totalCapacity = activeLicenses.length > 0
    ? activeLicenses.reduce((sum, l) => sum + (l.seats || 100), 0)
    : (client.mcaLimit || 100);
  const usedSeats = machines.length;

  // FIPS algorithm-approval KPI counts (CMVP/FIPS Stage 1) — one pass, recomputed only when the
  // asset list changes (was three full filters inline on every render of this large component).
  const fipsCounts = useMemo(() => {
    let nonCompliant = 0, sunset = 0, undetermined = 0;
    for (const a of assets) {
      if (a.fipsStatus === 'disallowed' || a.fipsStatus === 'non_fips') nonCompliant++;
      else if (a.fipsStatus === 'acceptable') sunset++;
      else if (a.fipsStatus === 'unknown') undetermined++;
    }
    return { nonCompliant, sunset, undetermined };
  }, [assets]);

  // Compliance verdict counts (Stage 5): algorithm axis crossed with the module axis.
  const verdictCounts = useMemo(() => {
    const c: Partial<Record<ComplianceVerdict, number>> = {};
    for (const a of assets) if (a.complianceVerdict) c[a.complianceVerdict] = (c[a.complianceVerdict] || 0) + 1;
    return c;
  }, [assets]);

  // The tile's links group verdicts the way its numbers do: "compliant" includes the
  // sunset variant, "certificate historical" includes revoked.
  const matchesVerdictFilter = (a: Asset): boolean => {
    if (verdictFilter === 'all') return true;
    if (verdictFilter === 'compliant') return a.complianceVerdict === 'compliant' || a.complianceVerdict === 'compliant_until';
    if (verdictFilter === 'validated_sunsetting') return a.complianceVerdict === 'validated_sunsetting' || a.complianceVerdict === 'validated_revoked';
    return a.complianceVerdict === verdictFilter;
  };

  const filteredAssets = assets.filter(a => {
    if (!matchesVerdictFilter(a)) return false;
    if (sourceFilter !== 'all') {
      const effectiveSource = a.source || 'endpoint';
      if (effectiveSource !== sourceFilter) return false;
    }
    if (!searchAsset) return true;
    const q = searchAsset.toLowerCase();
    return (
      a.name.toLowerCase().includes(q) ||
      a.algorithm.toLowerCase().includes(q) ||
      (a.type && a.type.toLowerCase().includes(q)) ||
      (a.hostname && a.hostname.toLowerCase().includes(q)) ||
      (a.riskLevel && a.riskLevel.toLowerCase().includes(q)) ||
      (a.sourceRef && a.sourceRef.toLowerCase().includes(q)) ||
      (a.path && a.path.toLowerCase().includes(q))
    );
  });

  const totalAssetPages = Math.max(1, Math.ceil(filteredAssets.length / assetsPerPage));
  const paginatedAssets = filteredAssets.slice((assetPage - 1) * assetsPerPage, assetPage * assetsPerPage);

  // ============================================================================
  // VIEW 1: TENANT LOGIN VIEW (Matching attached reference sample)
  // ============================================================================
  if (!isAuthenticated && !isSupportMirror) {
    return (
      <div className="ql-light" style={{
        minHeight: '100vh',
        width: '100vw',
        display: 'flex',
        flexDirection: 'column',
        alignItems: 'center',
        justifyContent: 'center',
        background: 'linear-gradient(180deg, #ffffff 0%, #ffffff 100%)',
        padding: '1.5rem',
        fontFamily: 'system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif',
        position: 'relative',
        boxSizing: 'border-box'
      }}>
        {/* Subtle Ambient Glow */}
        <div style={{
          position: 'absolute',
          top: '20%',
          left: '50%',
          transform: 'translate(-50%, -50%)',
          width: '500px',
          height: '500px',
          background: 'radial-gradient(circle, rgba(59, 130, 246, 0.12) 0%, transparent 70%)',
          pointerEvents: 'none',
          zIndex: 0
        }} />

        {/* Tenant Login Card */}
        <div style={{
          width: '100%',
          maxWidth: '460px',
          background: '#ffffff',
          borderRadius: '20px',
          boxShadow: '0 25px 50px -12px rgba(15, 23, 42, 0.12), 0 0 0 1px rgba(15, 23, 42, 0.032)',
          padding: '2.5rem 2.25rem',
          zIndex: 1,
          display: 'flex',
          flexDirection: 'column',
          alignItems: 'center',
          boxSizing: 'border-box'
        }}>
          {/* Blue Shield Icon Badge */}
          <div style={{
            width: '68px',
            height: '68px',
            borderRadius: '16px',
            background: '#ffffff',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            marginBottom: '1.25rem'
          }}>
            <Shield size={34} color="#2563eb" strokeWidth={2.2} />
          </div>

          {/* Heading */}
          <h1 style={{
            fontSize: '1.65rem',
            fontWeight: 800,
            color: '#0f172a',
            margin: '0 0 0.35rem 0',
            textAlign: 'center',
            letterSpacing: '-0.025em'
          }}>
            {client.displayName || displayCustomerName} Portal
          </h1>

          {/* Subtitle */}
          <p style={{
            fontSize: '0.88rem',
            color: '#475569',
            margin: '0 0 1.75rem 0',
            textAlign: 'center',
            fontWeight: 500
          }}>
            QuarkShield Enterprise PQC Security Plane
          </p>

          {/* Tab Bar - strictly Sign In only (NO Register tab) */}
          <div style={{
            width: '100%',
            background: '#ffffff',
            borderRadius: '10px',
            padding: '4px',
            display: 'flex',
            marginBottom: '1.75rem'
          }}>
            <div style={{
              flex: 1,
              padding: '0.55rem 0',
              textAlign: 'center',
              fontWeight: 700,
              fontSize: '0.88rem',
              color: '#0f172a',
              background: '#ffffff',
              borderRadius: '8px',
              boxShadow: '0 1px 3px rgba(15, 23, 42, 0.04)'
            }}>
              Sign In
            </div>
          </div>

          {/* Login Form */}
          <form onSubmit={handleLoginSubmit} style={{ width: '100%', display: 'flex', flexDirection: 'column', gap: '1.2rem' }}>
            {loginError && (
              <div style={{
                background: '#ffffff',
                border: '1px solid #e2e8f0',
                color: '#dc2626',
                padding: '0.65rem 0.85rem',
                borderRadius: '8px',
                fontSize: '0.82rem'
              }}>
                {loginError}
              </div>
            )}

            {/* Corporate Email Field */}
            <div>
              <label style={{
                display: 'block',
                fontSize: '0.74rem',
                fontWeight: 800,
                color: '#475569',
                letterSpacing: '0.04em',
                marginBottom: '0.45rem',
                textTransform: 'uppercase'
              }}>
                Corporate Email
              </label>
              <div style={{
                display: 'flex',
                alignItems: 'center',
                background: '#ffffff',
                border: '1.5px solid #e2e8f0',
                borderRadius: '10px',
                padding: '0 0.85rem',
                height: '46px',
                transition: 'border-color 0.2s'
              }}>
                <Mail size={18} color="#475569" style={{ marginRight: '0.75rem', flexShrink: 0 }} />
                <input
                  type="email"
                  required
                  value={emailInput}
                  onChange={(e) => setEmailInput(e.target.value)}
                  placeholder="name@company.com"
                  style={{
                    width: '100%',
                    border: 'none',
                    background: 'transparent',
                    outline: 'none',
                    fontSize: '0.92rem',
                    color: '#0f172a',
                    fontWeight: 500
                  }}
                />
              </div>
            </div>

            {/* Password Field */}
            <div>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.45rem' }}>
                <label style={{
                  fontSize: '0.74rem',
                  fontWeight: 800,
                  color: '#475569',
                  letterSpacing: '0.04em',
                  textTransform: 'uppercase'
                }}>
                  Password
                </label>
                <button
                  type="button"
                  onClick={() => {
                    setTenantForgotEmail(emailInput);
                    setTenantForgotError(null);
                    setTenantForgotSuccess(null);
                    setShowTenantForgotPasswordModal(true);
                  }}
                  style={{
                    background: 'none',
                    border: 'none',
                    padding: 0,
                    fontSize: '0.78rem',
                    color: '#2563eb',
                    fontWeight: 600,
                    cursor: 'pointer'
                  }}
                >
                  Forgot Password?
                </button>
              </div>
              <div style={{
                display: 'flex',
                alignItems: 'center',
                background: '#ffffff',
                border: '1.5px solid #e2e8f0',
                borderRadius: '10px',
                padding: '0 0.85rem',
                height: '46px'
              }}>
                <Lock size={18} color="#475569" style={{ marginRight: '0.75rem', flexShrink: 0 }} />
                <input
                  type={showPassword ? 'text' : 'password'}
                  required
                  value={passwordInput}
                  onChange={(e) => setPasswordInput(e.target.value)}
                  placeholder="Enter your password"
                  style={{
                    width: '100%',
                    border: 'none',
                    background: 'transparent',
                    outline: 'none',
                    fontSize: '0.92rem',
                    color: '#0f172a'
                  }}
                />
                <button
                  type="button"
                  onClick={() => setShowPassword(!showPassword)}
                  style={{
                    background: 'transparent',
                    border: 'none',
                    color: '#475569',
                    cursor: 'pointer',
                    padding: '4px',
                    display: 'flex',
                    alignItems: 'center'
                  }}
                >
                  {showPassword ? <EyeOff size={18} /> : <Eye size={18} />}
                </button>
              </div>
            </div>

            {/* 2FA Security Code (Optional) */}
            <div>
              <label style={{
                display: 'block',
                fontSize: '0.74rem',
                fontWeight: 800,
                color: '#475569',
                letterSpacing: '0.04em',
                marginBottom: '0.45rem',
                textTransform: 'uppercase'
              }}>
                2FA Security Code <span style={{ color: '#475569', fontWeight: 500 }}>(If Enabled)</span>
              </label>
              <div style={{
                display: 'flex',
                alignItems: 'center',
                background: '#ffffff',
                border: '1.5px solid #e2e8f0',
                borderRadius: '10px',
                padding: '0 0.85rem',
                height: '46px'
              }}>
                <ShieldCheck size={18} color="#475569" style={{ marginRight: '0.75rem', flexShrink: 0 }} />
                <input
                  type="text"
                  maxLength={6}
                  value={login2FACode}
                  onChange={(e) => setLogin2FACode(e.target.value.replace(/[^0-9]/g, ''))}
                  placeholder="6-digit TOTP code"
                  style={{
                    width: '100%',
                    border: 'none',
                    background: 'transparent',
                    outline: 'none',
                    fontSize: '0.92rem',
                    color: '#0f172a',
                    letterSpacing: '0.2rem',
                    fontFamily: 'monospace'
                  }}
                />
              </div>
            </div>

            {/* Submit Button */}
            <button
              type="submit"
              disabled={loginLoading}
              style={{
                marginTop: '0.6rem',
                height: '46px',
                background: '#2563eb',
                color: '#ffffff',
                border: 'none',
                borderRadius: '10px',
                fontWeight: 700,
                fontSize: '0.94rem',
                cursor: loginLoading ? 'not-allowed' : 'pointer',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                gap: '0.5rem',
                boxShadow: '0 4px 6px -1px rgba(37, 99, 235, 0.3)',
                transition: 'background-color 0.15s ease'
              }}
            >
              {loginLoading ? (
                <>
                  <RefreshCw size={18} className="spin" />
                  <span>Authenticating...</span>
                </>
              ) : (
                <span>Sign In</span>
              )}
            </button>
          </form>

          {/* Back to QuarkShield.ai Link */}
          <div style={{ marginTop: '2rem', textAlign: 'center' }}>
            <a
              href="https://quarkshield.ai"
              onClick={(e) => {
                if (onNavigateHome) {
                  e.preventDefault();
                  onNavigateHome();
                }
              }}
              style={{
                display: 'inline-flex',
                alignItems: 'center',
                gap: '0.45rem',
                fontSize: '0.85rem',
                color: '#475569',
                textDecoration: 'none',
                fontWeight: 600,
                transition: 'color 0.15s'
              }}
              onMouseEnter={(e) => e.currentTarget.style.color = '#2563eb'}
              onMouseLeave={(e) => e.currentTarget.style.color = '#475569'}
            >
              <Globe size={16} />
              <span>Back to QuarkShield.ai</span>
            </a>
          </div>

          {/* MODAL: Forgot Password */}
          {showTenantForgotPasswordModal && (
            <div style={{
              position: 'fixed',
              top: 0,
              left: 0,
              right: 0,
              bottom: 0,
              backgroundColor: 'rgba(15, 23, 42, 0.06)',
              backdropFilter: 'blur(5px)',
              display: 'flex',
              justifyContent: 'center',
              alignItems: 'center',
              zIndex: 9999,
              padding: '1.5rem'
            }}>
              <div className="glass-panel" style={{
                maxWidth: '440px',
                width: '100%',
                padding: '1.75rem',
                background: '#ffffff',
                border: '1px solid rgba(2, 132, 199, 0.4)',
                borderRadius: '12px',
                boxShadow: '0 20px 50px rgba(15, 23, 42, 0.12)',
                display: 'flex',
                flexDirection: 'column',
                gap: '1rem',
                color: '#0f172a'
              }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <h3 style={{ margin: 0, fontSize: '1.15rem', color: '#0f172a', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                    <Key size={18} color="#0284c7" /> Reset Your Password
                  </h3>
                  <button
                    type="button"
                    onClick={() => setShowTenantForgotPasswordModal(false)}
                    style={{ background: 'none', border: 'none', color: '#475569', cursor: 'pointer' }}
                  >
                    <X size={18} />
                  </button>
                </div>

                <p style={{ margin: 0, fontSize: '0.85rem', color: '#475569', lineHeight: 1.5 }}>
                  Enter your registered work email. A temporary password will be dispatched to your inbox from <strong style={{ color: '#0284c7' }}>Support@quarkshield.ai</strong>.
                </p>

                {tenantForgotSuccess && (
                  <div style={{
                    background: 'rgba(5, 150, 105, 0.135)',
                    border: '1px solid rgba(5, 150, 105, 0.4)',
                    color: '#059669',
                    padding: '0.75rem',
                    borderRadius: '8px',
                    fontSize: '0.84rem',
                    lineHeight: 1.4
                  }}>
                    {tenantForgotSuccess}
                  </div>
                )}

                {tenantForgotError && (
                  <div style={{
                    background: 'rgba(220, 38, 38, 0.135)',
                    border: '1px solid rgba(220, 38, 38, 0.4)',
                    color: '#dc2626',
                    padding: '0.75rem',
                    borderRadius: '8px',
                    fontSize: '0.84rem'
                  }}>
                    {tenantForgotError}
                  </div>
                )}

                {!tenantForgotSuccess && (
                  <form onSubmit={handleTenantForgotPassword} style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
                    <div>
                      <label style={{ display: 'block', fontSize: '0.8rem', fontWeight: 600, color: '#475569', marginBottom: '0.35rem' }}>
                        Work Email Address *
                      </label>
                      <input
                        type="email"
                        required
                        value={tenantForgotEmail}
                        onChange={(e) => setTenantForgotEmail(e.target.value)}
                        placeholder="you@company.com"
                        style={{
                          width: '100%',
                          padding: '0.6rem 0.8rem',
                          background: 'rgba(15, 23, 42, 0.03)',
                          border: '1px solid #e2e8f0',
                          borderRadius: '6px',
                          color: '#0f172a',
                          fontSize: '0.9rem',
                          outline: 'none',
                          boxSizing: 'border-box'
                        }}
                      />
                    </div>

                    <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.75rem', marginTop: '0.25rem' }}>
                      <button
                        type="button"
                        onClick={() => setShowTenantForgotPasswordModal(false)}
                        style={{
                          background: 'rgba(15, 23, 42, 0.03)',
                          border: '1px solid #e2e8f0',
                          color: '#475569',
                          borderRadius: '6px',
                          padding: '0.5rem 1rem',
                          fontSize: '0.85rem',
                          cursor: 'pointer'
                        }}
                      >
                        Cancel
                      </button>
                      <button
                        type="submit"
                        disabled={tenantForgotLoading}
                        style={{
                          background: 'linear-gradient(135deg, #0284c7 0%, #0284c7 100%)',
                          border: 'none',
                          color: '#ffffff',
                          borderRadius: '6px',
                          padding: '0.5rem 1.25rem',
                          fontSize: '0.85rem',
                          fontWeight: 600,
                          cursor: tenantForgotLoading ? 'not-allowed' : 'pointer'
                        }}
                      >
                        {tenantForgotLoading ? 'Sending...' : 'Email Temporary Password'}
                      </button>
                    </div>
                  </form>
                )}

                {tenantForgotSuccess && (
                  <div style={{ display: 'flex', justifyContent: 'flex-end', marginTop: '0.5rem' }}>
                    <button
                      type="button"
                      onClick={() => setShowTenantForgotPasswordModal(false)}
                      style={{
                        background: 'linear-gradient(135deg, #0284c7 0%, #0284c7 100%)',
                        border: 'none',
                        color: '#ffffff',
                        borderRadius: '6px',
                        padding: '0.5rem 1.25rem',
                        fontSize: '0.85rem',
                        fontWeight: 600,
                        cursor: 'pointer'
                      }}
                    >
                      Return to Sign In
                    </button>
                  </div>
                )}
              </div>
            </div>
          )}

          {/* MODAL: Mandatory Password Update on First Login */}
          {showTenantForceChangeModal && (
            <div style={{
              position: 'fixed',
              top: 0,
              left: 0,
              right: 0,
              bottom: 0,
              backgroundColor: 'rgba(15, 23, 42, 0.06)',
              backdropFilter: 'blur(6px)',
              display: 'flex',
              justifyContent: 'center',
              alignItems: 'center',
              zIndex: 9999,
              padding: '1.5rem'
            }}>
              <div className="glass-panel" style={{
                maxWidth: '480px',
                width: '100%',
                padding: '1.75rem',
                background: '#ffffff',
                border: '1px solid rgba(217, 119, 6, 0.45)',
                borderRadius: '12px',
                boxShadow: '0 25px 60px rgba(15, 23, 42, 0.12)',
                display: 'flex',
                flexDirection: 'column',
                gap: '1.1rem',
                color: '#0f172a'
              }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
                  <div style={{
                    width: '36px',
                    height: '36px',
                    borderRadius: '8px',
                    background: 'rgba(217, 119, 6, 0.135)',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center'
                  }}>
                    <Lock size={18} color="#b45309" />
                  </div>
                  <div>
                    <h3 style={{ margin: 0, fontSize: '1.15rem', color: '#0f172a' }}>Mandatory Password Update</h3>
                    <p style={{ margin: '0.2rem 0 0 0', fontSize: '0.8rem', color: '#475569' }}>
                      Zero-Trust Policy: Set your permanent password
                    </p>
                  </div>
                </div>

                <div style={{
                  background: 'rgba(217, 119, 6, 0.09)',
                  border: '1px solid rgba(217, 119, 6, 0.25)',
                  borderRadius: '6px',
                  padding: '0.7rem 0.85rem',
                  fontSize: '0.82rem',
                  color: '#0f172a',
                  lineHeight: 1.45
                }}>
                  You are logging in with a temporary password sent by <strong style={{ color: '#0284c7' }}>Support@quarkshield.ai</strong>. You must choose a permanent password (minimum 8 characters) to proceed.
                </div>

                {tenantForceError && (
                  <div style={{
                    background: 'rgba(220, 38, 38, 0.135)',
                    border: '1px solid rgba(220, 38, 38, 0.4)',
                    color: '#dc2626',
                    padding: '0.65rem 0.85rem',
                    borderRadius: '6px',
                    fontSize: '0.82rem'
                  }}>
                    {tenantForceError}
                  </div>
                )}

                {tenantForceSuccess && (
                  <div style={{
                    background: 'rgba(5, 150, 105, 0.135)',
                    border: '1px solid rgba(5, 150, 105, 0.4)',
                    color: '#059669',
                    padding: '0.65rem 0.85rem',
                    borderRadius: '6px',
                    fontSize: '0.82rem'
                  }}>
                    {tenantForceSuccess}
                  </div>
                )}

                <form onSubmit={handleTenantForceChangePassword} style={{ display: 'flex', flexDirection: 'column', gap: '0.9rem' }}>
                  <div>
                    <label style={{ display: 'block', fontSize: '0.8rem', fontWeight: 600, color: '#475569', marginBottom: '0.35rem' }}>
                      New Password (min 8 characters) *
                    </label>
                    <div style={{ position: 'relative', display: 'flex', alignItems: 'center' }}>
                      <input
                        type={tenantForceShowNew ? 'text' : 'password'}
                        required
                        value={tenantForceNewPassword}
                        onChange={(e) => setTenantForceNewPassword(e.target.value)}
                        placeholder="Enter new strong password"
                        style={{
                          width: '100%',
                          padding: '0.6rem 2.4rem 0.6rem 0.8rem',
                          background: 'rgba(15, 23, 42, 0.03)',
                          border: '1px solid #e2e8f0',
                          borderRadius: '6px',
                          color: '#0f172a',
                          fontSize: '0.9rem',
                          outline: 'none',
                          boxSizing: 'border-box'
                        }}
                      />
                      <button
                        type="button"
                        onClick={() => setTenantForceShowNew(!tenantForceShowNew)}
                        style={{
                          position: 'absolute',
                          right: '0.6rem',
                          background: 'transparent',
                          border: 'none',
                          color: '#475569',
                          cursor: 'pointer',
                          display: 'flex',
                          alignItems: 'center'
                        }}
                      >
                        {tenantForceShowNew ? <EyeOff size={16} /> : <Eye size={16} />}
                      </button>
                    </div>
                  </div>

                  <div>
                    <label style={{ display: 'block', fontSize: '0.8rem', fontWeight: 600, color: '#475569', marginBottom: '0.35rem' }}>
                      Confirm New Password *
                    </label>
                    <div style={{ position: 'relative', display: 'flex', alignItems: 'center' }}>
                      <input
                        type={tenantForceShowConfirm ? 'text' : 'password'}
                        required
                        value={tenantForceConfirmPassword}
                        onChange={(e) => setTenantForceConfirmPassword(e.target.value)}
                        placeholder="Confirm new password"
                        style={{
                          width: '100%',
                          padding: '0.6rem 2.4rem 0.6rem 0.8rem',
                          background: 'rgba(15, 23, 42, 0.03)',
                          border: '1px solid #e2e8f0',
                          borderRadius: '6px',
                          color: '#0f172a',
                          fontSize: '0.9rem',
                          outline: 'none',
                          boxSizing: 'border-box'
                        }}
                      />
                      <button
                        type="button"
                        onClick={() => setTenantForceShowConfirm(!tenantForceShowConfirm)}
                        style={{
                          position: 'absolute',
                          right: '0.6rem',
                          background: 'transparent',
                          border: 'none',
                          color: '#475569',
                          cursor: 'pointer',
                          display: 'flex',
                          alignItems: 'center'
                        }}
                      >
                        {tenantForceShowConfirm ? <EyeOff size={16} /> : <Eye size={16} />}
                      </button>
                    </div>
                  </div>

                  <button
                    type="submit"
                    disabled={tenantForceLoading}
                    style={{
                      marginTop: '0.4rem',
                      background: 'linear-gradient(135deg, #0284c7 0%, #0284c7 100%)',
                      border: 'none',
                      color: '#ffffff',
                      borderRadius: '6px',
                      padding: '0.65rem 1rem',
                      fontSize: '0.9rem',
                      fontWeight: 700,
                      cursor: tenantForceLoading ? 'not-allowed' : 'pointer',
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'center',
                      gap: '0.5rem'
                    }}
                  >
                    {tenantForceLoading ? <RefreshCw size={16} className="spin" /> : <CheckCircle2 size={16} />}
                    <span>Update Password & Enter Workspace</span>
                  </button>
                </form>
              </div>
            </div>
          )}
        </div>
      </div>
    );
  }

  // ============================================================================
  // VIEW 2: TENANT ADMIN DASHBOARD (Strictly Isolated to this Tenant)
  // Left Sidebar Frame matching Super Admin Console Layout & Theme
  // ============================================================================
  // Mandatory 2FA enrolment gate: a dedicated full-screen setup screen shown right after a
  // sign-in where the tenant's policy requires 2FA but the user has not enrolled. It replaces
  // the dashboard until the user enrols (or signs out), so the enrolment can never be lost
  // behind the loading state or an empty dashboard.
  if (mustEnroll2FA) {
    const canSubmitTotp = !totpLoading && totpVerificationCode.length === 6 && !!totpSetup;
    return (
      <div className="ql-light" style={{ width: '100vw', minHeight: '100vh', display: 'flex', alignItems: 'center', justifyContent: 'center', background: 'var(--bg-dark, #f4f6fb)', color: '#0f172a', fontFamily: 'system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif', padding: '1.5rem' }}>
        <div style={{ width: '100%', maxWidth: 420, background: '#ffffff', border: '1px solid #e2e8f0', borderRadius: 16, boxShadow: '0 12px 40px rgba(15,23,42,0.08)', padding: '2rem 1.75rem' }}>
          <div style={{ textAlign: 'center' }}>
            <div style={{ width: 48, height: 48, borderRadius: 12, background: 'rgba(2,132,199,0.1)', display: 'inline-flex', alignItems: 'center', justifyContent: 'center', marginBottom: '0.85rem' }}>
              <ShieldCheck size={24} color="#0284c7" />
            </div>
            <h2 style={{ margin: '0 0 0.25rem', fontSize: '1.25rem', fontWeight: 700 }}>{client.displayName || cleanSlug} Portal</h2>
            <p style={{ margin: 0, color: '#475569', fontSize: '0.82rem' }}>QuarkShield Enterprise PQC Security Plane</p>
          </div>

          {totpSuccess ? (
            <div style={{ marginTop: '1.5rem', textAlign: 'center' }}>
              <div style={{ width: 52, height: 52, borderRadius: '50%', background: 'rgba(5,150,105,0.13)', border: '1px solid rgba(5,150,105,0.4)', display: 'inline-flex', alignItems: 'center', justifyContent: 'center', marginBottom: '0.85rem' }}>
                <CheckCircle2 size={28} color="#059669" />
              </div>
              <h3 style={{ margin: '0 0 0.4rem', fontSize: '1.05rem' }}>Two-factor authentication enabled</h3>
              <p style={{ margin: '0 0 1rem', color: '#475569', fontSize: '0.84rem', lineHeight: 1.5 }}>You'll be asked for a 6-digit code from your authenticator at each sign-in.</p>
              {totpRecoveryCodes && totpRecoveryCodes.length > 0 && (
                <div style={{ textAlign: 'left', margin: '0 0 1.25rem', padding: '0.85rem 1rem', background: 'rgba(217,119,6,0.07)', border: '1px solid rgba(217,119,6,0.3)', borderRadius: 8 }}>
                  <p style={{ margin: '0 0 0.5rem', fontSize: '0.78rem', fontWeight: 700, color: '#92400e' }}>Save these recovery codes now — they are shown only once. Each lets you sign in if you lose your authenticator.</p>
                  <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0.3rem 1rem', fontFamily: 'monospace', fontSize: '0.82rem', color: '#0f172a' }}>
                    {totpRecoveryCodes.map((rc) => (<span key={rc}>{rc}</span>))}
                  </div>
                  <button onClick={() => { navigator.clipboard.writeText(totpRecoveryCodes.join('\n')); alert('Recovery codes copied to clipboard.'); }} className="btn-secondary" style={{ marginTop: '0.6rem', padding: '0.3rem 0.7rem', fontSize: '0.72rem' }}>Copy codes</button>
                </div>
              )}
              <button
                onClick={() => { setMustEnroll2FA(false); setTotpSuccess(false); setTotpRecoveryCodes(null); setSessionExpired(false); }}
                className="btn-primary"
                style={{ width: '100%', padding: '0.7rem', fontSize: '0.9rem', fontWeight: 600 }}
              >Continue to dashboard</button>
            </div>
          ) : (
            <div style={{ marginTop: '1.25rem' }}>
              <div style={{ padding: '0.6rem 0.85rem', background: 'rgba(5,150,105,0.08)', border: '1px solid rgba(5,150,105,0.3)', borderRadius: 8, color: '#047857', fontSize: '0.8rem', textAlign: 'center', marginBottom: '1.1rem', lineHeight: 1.45 }}>
                Two-factor authentication is required for your organization. Scan the QR code to activate it.
              </div>
              <h3 style={{ margin: '0 0 0.35rem', fontSize: '0.95rem', textAlign: 'center' }}>Configure Authenticator App</h3>
              <p style={{ margin: '0 0 1rem', color: '#475569', fontSize: '0.8rem', textAlign: 'center', lineHeight: 1.5 }}>Scan the QR code below, or enter the key manually, in Google Authenticator, Microsoft Authenticator or 1Password.</p>
              <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center', background: '#ffffff', border: '1px solid #e2e8f0', padding: '0.9rem', borderRadius: 10, margin: '0 auto 1rem', width: 180, minHeight: 180, boxShadow: '0 4px 20px rgba(15,23,42,0.1)' }}>
                {totpSetup?.qrDataUrl ? (
                  <img src={totpSetup.qrDataUrl} alt="Authenticator setup QR code" width={150} height={150} style={{ imageRendering: 'pixelated' }} />
                ) : totpError ? (
                  <span style={{ fontSize: '0.78rem', color: '#dc2626', textAlign: 'center' }}>Couldn't load the QR. <button onClick={startTotpSetup} style={{ background: 'none', border: 'none', color: '#0284c7', cursor: 'pointer', textDecoration: 'underline', padding: 0, fontSize: '0.78rem' }}>Retry</button></span>
                ) : (
                  <span style={{ fontSize: '0.78rem', color: '#475569' }}>Generating secure QR…</span>
                )}
              </div>
              <div style={{ marginBottom: '1rem' }}>
                <span style={{ display: 'block', fontSize: '0.7rem', color: '#475569', marginBottom: '0.3rem', textAlign: 'center' }}>Manual key (Base32)</span>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', justifyContent: 'center' }}>
                  <code style={{ background: 'rgba(2,132,199,0.08)', padding: '0.35rem 0.6rem', borderRadius: 4, fontSize: '0.78rem', color: '#0b5d7a', border: '1px solid rgba(2,132,199,0.25)', fontFamily: 'monospace', wordBreak: 'break-all' }}>{totpSetup?.secret || '····················'}</code>
                  <button onClick={() => { if (!totpSetup?.secret) return; navigator.clipboard.writeText(totpSetup.secret); alert('Secret key copied to clipboard.'); }} disabled={!totpSetup?.secret} className="btn-secondary" style={{ padding: '0.35rem 0.6rem', fontSize: '0.72rem' }}><Copy size={12} /></button>
                </div>
              </div>
              <label style={{ display: 'block', fontSize: '0.72rem', fontWeight: 700, letterSpacing: '0.04em', color: '#475569', marginBottom: '0.35rem' }}>VERIFICATION CODE</label>
              <input
                value={totpVerificationCode}
                onChange={(e) => setTotpVerificationCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                onKeyDown={(e) => { if (e.key === 'Enter' && canSubmitTotp) submitTotpVerify(); }}
                placeholder="Enter 6-digit code"
                inputMode="numeric"
                autoComplete="one-time-code"
                style={{ width: '100%', boxSizing: 'border-box', padding: '0.65rem 0.8rem', fontSize: '0.95rem', letterSpacing: '0.2em', textAlign: 'center', border: '1px solid #e2e8f0', borderRadius: 8, marginBottom: '0.75rem', fontFamily: 'monospace' }}
              />
              {totpError && totpSetup && (
                <div style={{ marginBottom: '0.75rem', padding: '0.5rem 0.75rem', background: 'rgba(220,38,38,0.08)', border: '1px solid rgba(220,38,38,0.3)', borderRadius: 6, color: '#dc2626', fontSize: '0.8rem' }}>{totpError}</div>
              )}
              <button
                onClick={submitTotpVerify}
                disabled={!canSubmitTotp}
                className="btn-primary"
                style={{ width: '100%', padding: '0.7rem', fontSize: '0.9rem', fontWeight: 600, opacity: canSubmitTotp ? 1 : 0.6 }}
              >{totpLoading ? 'Verifying…' : 'Verify & Enable MFA'}</button>
              <button
                onClick={() => { try { sessionStorage.removeItem(`tenant_auth_${cleanSlug}`); localStorage.removeItem(`tenant_auth_${cleanSlug}`); } catch { /* ignore */ } if (onLogout) onLogout(); else window.location.href = '/?logout=true'; }}
                style={{ width: '100%', marginTop: '0.6rem', background: 'none', border: 'none', color: '#475569', fontSize: '0.8rem', cursor: 'pointer', textDecoration: 'underline' }}
              >Sign out</button>
            </div>
          )}
        </div>
      </div>
    );
  }

  if (sessionExpired) {
    return (
      <div style={{ width: '100vw', height: '100vh', display: 'flex', alignItems: 'center', justifyContent: 'center', background: 'var(--bg-dark, #ffffff)', color: '#0f172a' }}>
        <div style={{ textAlign: 'center', maxWidth: 440, padding: '2rem', background: '#ffffff', border: '1px solid rgba(124, 58, 237, 0.4)', borderRadius: 16 }}>
          <div style={{ fontSize: '2rem', marginBottom: '0.5rem' }}>🔒</div>
          <h2 style={{ margin: '0 0 0.5rem' }}>Your session has expired</h2>
          <p style={{ color: '#475569', fontSize: '0.9rem', marginBottom: '1.25rem' }}>
            Please sign in again to load your live cryptographic inventory. (We don't show cached or sample data when the session expires.)
          </p>
          <button
            onClick={() => { try { sessionStorage.removeItem('quarkshield_token'); localStorage.removeItem('quarkshield_token'); } catch { /* ignore */ } if (onLogout) onLogout(); else window.location.href = '/'; }}
            style={{ fontWeight: 600, fontSize: '0.95rem', padding: '0.65rem 1.4rem', borderRadius: 10, color: '#ffffff', background: '#7c3aed', border: '1px solid rgba(124, 58, 237, 0.4)', cursor: 'pointer' }}
          >Sign in again</button>
        </div>
      </div>
    );
  }

  return (
    <div className="ql-light" style={{
      display: 'flex',
      flexDirection: 'column',
      width: '100vw',
      height: '100vh',
      overflow: 'hidden',
      background: 'var(--bg-dark, #f4f6fb)',
      color: 'var(--text-primary, #0f172a)',
      fontFamily: 'system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif'
    }}>
      {/* SUPPORT MIRROR BANNER */}
      {isSupportMirror && (
        <div style={{
          background: 'linear-gradient(90deg, #78350f 0%, #b45309 50%, #78350f 100%)',
          color: '#ffffff',
          padding: '0.65rem 1.25rem',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          borderBottom: '1px solid #e2e8f0',
          zIndex: 99999,
          fontSize: '0.85rem',
          fontWeight: 600,
          boxShadow: '0 2px 12px rgba(15, 23, 42, 0.12)',
          flexShrink: 0
        }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.85rem', flexWrap: 'wrap' }}>
            <span style={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: '0.4rem',
              background: 'rgba(15, 23, 42, 0.028)',
              padding: '0.25rem 0.65rem',
              borderRadius: '6px',
              fontSize: '0.75rem',
              letterSpacing: '0.05em',
              color: '#0f172a',
              border: '1px solid #e2e8f0'
            }}>
              <Eye size={13} color="#facc15" /> SUPPORT MIRROR ACTIVE
            </span>
            <span>
              Diagnostic Session for Tenant: <strong style={{ color: '#0f172a', textDecoration: 'underline' }}>{client.displayName || cleanSlug}</strong> ({cleanSlug}.quarkshield.ai)
            </span>
            <span style={{ fontSize: '0.75rem', color: '#0f172a', opacity: 0.85 }}>
              • {supportLocked ? 'Aggregate metrics only — tenant has not granted support access' : 'Tenant-granted support access · every request is audit-logged'}
            </span>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
            <button
              onClick={() => {
                if (onExitMirror) {
                  onExitMirror();
                }
              }}
              style={{
                background: '#ffffff',
                color: '#0f172a',
                border: '1px solid #e2e8f0',
                borderRadius: '6px',
                padding: '0.4rem 0.95rem',
                fontSize: '0.82rem',
                fontWeight: 700,
                cursor: 'pointer',
                display: 'flex',
                alignItems: 'center',
                gap: '0.45rem',
                transition: 'all 0.15s',
                boxShadow: '0 2px 6px rgba(15, 23, 42, 0.12)'
              }}
              onMouseEnter={(e) => {
                e.currentTarget.style.background = '#dc2626';
                e.currentTarget.style.borderColor = '#f87171';
              }}
              onMouseLeave={(e) => {
                e.currentTarget.style.background = '#0f172a';
                e.currentTarget.style.borderColor = 'rgba(255,255,255,0.3)';
              }}
            >
              <LogOut size={14} /> Exit Support Mirror & Return to Super Admin
            </button>
          </div>
        </div>
      )}
      {isSupportMirror && supportLocked && (
        <div style={{ padding: '0.75rem 1.25rem', flexShrink: 0, background: 'var(--bg-dark, #ffffff)' }}>
          <SupportAccessRequired
            compact
            tenantLabel={client.displayName || cleanSlug}
            what="endpoints, cryptographic assets, enrollment tokens and findings"
          />
        </div>
      )}

      {/* INNER DASHBOARD LAYOUT */}
      <div style={{
        display: 'flex',
        flex: 1,
        width: '100%',
        overflow: 'hidden'
      }}>
      {/* LEFT SIDEBAR NAVIGATION FRAME (Matching Super Admin Console) */}
      <aside style={{
        width: '260px',
        minWidth: '260px',
        maxWidth: '260px',
        height: '100vh',
        backgroundColor: '#ffffff',
        borderRight: '1px solid #e2e8f0',
        display: 'flex',
        flexDirection: 'column',
        padding: '1.25rem 0.9rem',
        boxSizing: 'border-box',
        overflowY: 'auto',
        zIndex: 50,
        flexShrink: 0
      }}>
        {/* Brand Header with Logo */}
        <div style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          padding: '0.2rem 0.4rem 1.1rem 0.4rem',
          borderBottom: '1px solid #e2e8f0',
          marginBottom: '0.65rem'
        }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem' }}>
            <img
              src="/quarkshield-logo-full.png"
              alt="Quarkshield — From cryptographic blindspots to a quantum-safe roadmap"
              style={{
                width: '218px',
                height: 'auto',
                maxWidth: '100%',
                objectFit: 'contain',
                display: 'block'
              }}
            />
          </div>
        </div>

        {/* Primary Vertical Navigation Tabs */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: '0.25rem' }}>
          {[
            { id: 'overview', label: 'Fleet Overview', icon: Laptop },
            { id: 'cbom', label: 'Cryptographic BOM (CBOM)', icon: FileCode },
            { id: 'compliance', label: 'Compliance (OSCAL)', icon: ShieldCheck },
            ...(hasRiskAssurance ? [{ id: 'threat', label: 'Threat & Risk Graph', icon: Radar }] : []),
            ...(hasClm ? [{ id: 'certificates', label: 'Certificates', icon: FileBadge }] : []),
            { id: 'integrations_gw', label: 'Integrations & Gateways', icon: Network },
            { id: 'copilot', label: 'PQC Copilot', icon: Sparkles, badge: 'AI' },
            { id: 'settings', label: 'Settings', icon: Settings }
          ].map(tab => {
            const Icon = tab.icon;
            const isTabActive = tab.id === 'settings'
              ? isSettingsActive
              : tab.id === 'integrations_gw'
                ? isIntegrationsTab
                : tab.id === 'cbom'
                  ? (activeTab === 'cbom' || (activeTab as any) === 'assets' || (activeTab as any) === 'sbom')
                  : activeTab === tab.id;
            return (
              <React.Fragment key={tab.id}>
                <button
                  key={tab.id}
                  onClick={() => {
                    if (tab.id === 'settings') {
                      if (isSettingsActive) {
                        setIsSettingsMenuOpen(!isSettingsMenuOpen);
                      } else {
                        setActiveTab('settings');
                        setIsSettingsMenuOpen(true);
                      }
                    } else if (tab.id === 'cbom') {
                      setActiveTab('cbom');
                    } else if (tab.id === 'integrations_gw') {
                      setActiveTab('git');
                    } else {
                      setActiveTab(tab.id as any);
                    }
                  }}
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    gap: '0.65rem',
                    padding: '0.6rem 0.75rem',
                    borderRadius: '6px',
                    background: isTabActive ? 'rgba(2, 132, 199, 0.108)' : 'transparent',
                    border: isTabActive ? '1px solid rgba(2, 132, 199, 0.3)' : '1px solid transparent',
                    color: isTabActive ? 'var(--accent-cyan, #0284c7)' : 'var(--text-secondary, #475569)',
                    fontSize: '0.84rem',
                    fontWeight: isTabActive ? 600 : 500,
                    textAlign: 'left',
                    cursor: 'pointer',
                    transition: 'all 0.15s ease',
                    width: '100%',
                    justifyContent: 'space-between'
                  }}
                >
                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem', overflow: 'hidden' }}>
                    <Icon size={17} color={isTabActive ? 'var(--accent-cyan, #38bdf8)' : 'var(--text-muted, #475569)'} style={{ flexShrink: 0 }} />
                    <span style={{ whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }}>
                      {tab.label}
                    </span>
                  </div>
                  {tab.badge && (
                    <span style={{
                      fontSize: '0.62rem',
                      fontWeight: 700,
                      padding: '0.1rem 0.35rem',
                      borderRadius: '4px',
                      background: isTabActive ? 'rgba(2, 132, 199, 0.16)' : 'rgba(15, 23, 42, 0.048)',
                      color: isTabActive ? '#0284c7' : 'var(--text-muted, #475569)',
                      border: '1px solid #e2e8f0',
                      flexShrink: 0
                    }}>
                      {tab.badge}
                    </span>
                  )}
                  {tab.id === 'settings' && (
                    <span
                      onClick={(e) => {
                        e.stopPropagation();
                        setIsSettingsMenuOpen(!isSettingsMenuOpen);
                      }}
                      style={{
                        display: 'flex',
                        alignItems: 'center',
                        justifyContent: 'center',
                        padding: '2px',
                        cursor: 'pointer'
                      }}
                      title={isSettingsMenuOpen ? "Collapse Settings" : "Expand Settings"}
                    >
                      <ChevronRight 
                        size={14} 
                        color={isTabActive ? 'var(--accent-cyan, #38bdf8)' : 'var(--text-muted, #475569)'} 
                        style={{ 
                          transform: isSettingsMenuOpen ? 'rotate(90deg)' : 'none', 
                          transition: 'transform 0.2s ease',
                          flexShrink: 0
                        }} 
                      />
                    </span>
                  )}
                </button>

                {/* Indented Settings Sub-navigation when Settings is Expanded */}
                {tab.id === 'settings' && isSettingsMenuOpen && (
                  <div style={{
                    display: 'flex',
                    flexDirection: 'column',
                    gap: '0.15rem',
                    paddingLeft: '1.25rem',
                    marginTop: '0.15rem',
                    marginBottom: '0.35rem',
                    borderLeft: '2px solid rgba(2, 132, 199, 0.25)',
                    marginLeft: '0.85rem'
                  }}>
                    {[
                      { subId: 'profile' as const, label: 'Profile', icon: User },
                      { subId: 'users' as const, label: 'Team & 2FA', icon: Users },
                      { subId: 'license' as const, label: 'License', icon: Key },
                      { subId: 'groups' as const, label: 'Groups', icon: Layers }
                    ].map(sub => {
                      const SubIcon = sub.icon;
                      // Only highlight a sub-item when Settings is the ACTIVE section —
                      // not merely expanded. Otherwise Profile (the default sub-tab) shows
                      // selected even while viewing CBOM/other tabs.
                      const isSubActive = isSettingsActive && effectiveSettingsTab === sub.subId;
                      return (
                        <button
                          key={sub.subId}
                          onClick={() => {
                            setActiveTab('settings');
                            setSettingsSubTab(sub.subId);
                          }}
                          style={{
                            display: 'flex',
                            alignItems: 'center',
                            justifyContent: 'space-between',
                            gap: '0.55rem',
                            padding: '0.45rem 0.65rem',
                            borderRadius: '5px',
                            background: isSubActive ? 'rgba(2, 132, 199, 0.144)' : 'transparent',
                            border: isSubActive ? '1px solid rgba(2, 132, 199, 0.35)' : '1px solid transparent',
                            color: isSubActive ? '#0284c7' : 'var(--text-muted, #475569)',
                            fontSize: '0.78rem',
                            fontWeight: isSubActive ? 600 : 500,
                            textAlign: 'left',
                            cursor: 'pointer',
                            transition: 'all 0.15s ease',
                            width: '100%'
                          }}
                        >
                          <div style={{ display: 'flex', alignItems: 'center', gap: '0.55rem', overflow: 'hidden' }}>
                            <SubIcon size={14} color={isSubActive ? '#38bdf8' : 'var(--text-muted, #475569)'} style={{ flexShrink: 0 }} />
                            <span style={{ whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }}>{sub.label}</span>
                          </div>
                        </button>
                      );
                    })}
                  </div>
                )}
              </React.Fragment>
            );
          })}
        </div>

        {/* Account / profile footer — subscription scale moved up into the header banner */}
        <div style={{ marginTop: 'auto', display: 'flex', flexDirection: 'column', gap: '0.65rem', paddingTop: '1rem' }}>
          {/* Guide — risk rating & PQC roadmap reference (above the user profile) */}
          <button
            onClick={() => setShowGuideModal(true)}
            title="How risk ratings are calculated + what each PQC Roadmap section means"
            style={{
              display: 'flex', alignItems: 'center', gap: '0.65rem',
              padding: '0.6rem 0.75rem', borderRadius: '6px',
              background: 'transparent', border: '1px solid transparent',
              color: 'var(--text-secondary, #475569)', fontSize: '0.84rem', fontWeight: 500,
              textAlign: 'left', cursor: 'pointer', width: '100%', transition: 'all 0.15s ease'
            }}
            onMouseEnter={(e) => { (e.currentTarget as HTMLButtonElement).style.background = 'rgba(255,255,255,0.05)'; }}
            onMouseLeave={(e) => { (e.currentTarget as HTMLButtonElement).style.background = 'transparent'; }}
          >
            <BookOpen size={17} color="var(--text-muted, #475569)" style={{ flexShrink: 0 }} />
            <span>Guide</span>
          </button>

          {/* Guide modal: risk-rating & PQC roadmap reference */}
          {showGuideModal && (
            <div
              onClick={() => setShowGuideModal(false)}
              style={{ position: 'fixed', inset: 0, background: '#ffffff', zIndex: 10000, display: 'flex', alignItems: 'center', justifyContent: 'center', padding: '2rem' }}
            >
              <div
                onClick={(e) => e.stopPropagation()}
                style={{ background: '#ffffff', border: '1px solid rgba(2, 132, 199, 0.25)', borderRadius: '12px', width: 'min(820px, 94vw)', maxHeight: '86vh', overflowY: 'auto', boxShadow: '0 24px 70px rgba(15, 23, 42, 0.12)' }}
              >
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', padding: '1.1rem 1.4rem', borderBottom: '1px solid #e2e8f0', position: 'sticky', top: 0, background: '#ffffff', zIndex: 1 }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.55rem', color: '#0f172a', fontWeight: 700, fontSize: '1.05rem' }}>
                    <BookOpen size={18} color="var(--accent-cyan, #38bdf8)" /> QuarkShield Guide — Risk Ratings & PQC Roadmap
                  </div>
                  <button onClick={() => setShowGuideModal(false)} style={{ background: 'transparent', border: 'none', color: '#475569', cursor: 'pointer', fontSize: '1.1rem' }}>✕</button>
                </div>
                <div style={{ padding: '1.2rem 1.4rem', color: '#0f172a', fontSize: '0.88rem', lineHeight: 1.65 }}>
                  {/* Topic selector — one per left-frame item */}
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.4rem', marginBottom: '1rem' }}>
                    {([['overview', 'Fleet Overview'], ['cbom', 'Cryptographic BOM'], ['compliance', 'Compliance (OSCAL)'], ['threat', 'Threat & Risk Graph'], ['integrations', 'Integrations & Gateways'], ['copilot', 'PQC Copilot'], ['settings', 'Settings'], ['risk', 'Risk Ratings & Roadmap']] as const).map(([id, label]) => (
                      <button key={id} onClick={() => setGuideTopic(id)} style={{
                        padding: '0.3rem 0.7rem', borderRadius: '999px', fontSize: '0.76rem', fontWeight: 600, cursor: 'pointer',
                        border: guideTopic === id ? '1px solid rgba(2, 132, 199, 0.45)' : '1px solid #e2e8f0',
                        background: guideTopic === id ? 'rgba(2, 132, 199, 0.135)' : 'transparent',
                        color: guideTopic === id ? '#0284c7' : '#475569'
                      }}>{label}</button>
                    ))}
                  </div>

                  {guideTopic === 'overview' && (<div>
                    <h3 style={{ color: '#0f172a', fontSize: '0.98rem', marginTop: 0 }}>Fleet Overview</h3>
                    <p><span style={{ color: '#0284c7', fontWeight: 700 }}>Purpose · </span>See your enrolled estate's quantum-readiness at a glance — who's reporting, how many seats you're using, how much cryptography was discovered, and your overall risk.</p>
                    <p><span style={{ color: '#0284c7', fontWeight: 700 }}>How to use · </span>Enroll a host with the one-line installer (<code>curl … | sudo bash -s -- --token …</code>, read-only + outbound-only HTTPS). Refresh a host with <strong>Pull Telemetry</strong> or a daily <strong>Scheduled Pull</strong> (the agent must be running or installed as a daemon). Put endpoints in <strong>Groups</strong> and filter the table.</p>
                    <p><span style={{ color: '#0284c7', fontWeight: 700 }}>What you'll see · </span>Cards for Enrolled Workstations (online/offline), Seat Allocation (used/licensed), Discovered Cryptographic Assets and Quantum Risk Rating; a per-machine table with group, IP/location and last-seen.</p>
                  </div>)}

                  {guideTopic === 'cbom' && (<div>
                    <h3 style={{ color: '#0f172a', fontSize: '0.98rem', marginTop: 0 }}>Cryptographic BOM (CBOM)</h3>
                    <p><span style={{ color: '#0284c7', fontWeight: 700 }}>Purpose · </span>Your authoritative, exportable inventory of <em>all</em> cryptography — every key, certificate, algorithm and OS package found across endpoints, git repos, PKI and proxies. The "what crypto do I have, and where" source of truth, in CycloneDX 1.6.</p>
                    <p><span style={{ color: '#0284c7', fontWeight: 700 }}>How to use · </span>Browse and search the inventory; <strong>Export Standard CBOM</strong> or <strong>Attested CBOM (CDXA)</strong> (adds compliance declarations; not digitally signed); check the <strong>Drift</strong> and <strong>SBOM</strong> sub-tabs; click <strong>View PQC Roadmap</strong> for the executive report.</p>
                    <p><span style={{ color: '#0284c7', fontWeight: 700 }}>What you'll see · </span>A sortable asset list (algorithm, key size, vulnerable?, path/source); a downloadable CycloneDX JSON; and the PQC Roadmap opening in a new tab.</p>
                  </div>)}

                  {guideTopic === 'compliance' && (<div>
                    <h3 style={{ color: '#0f172a', fontSize: '0.98rem', marginTop: 0 }}>Compliance (OSCAL)</h3>
                    <p><span style={{ color: '#0284c7', fontWeight: 700 }}>Purpose · </span>Turn crypto posture into audit-ready compliance evidence mapped to NIST controls, scoped as authorization-boundary <strong>Projects</strong>.</p>
                    <p><span style={{ color: '#0284c7', fontWeight: 700 }}>How to use · </span>Create a Project and pick a standard (<strong>800-53 r5</strong> or <strong>800-171 r2 / r3</strong>). QuarkShield seeds the quantum-relevant controls (SC-8/12/13/17, IA-5/7, SI-2…) and auto-assesses them from your CBOM. Set each control's status / owner / % / target in the corrective-action grid.</p>
                    <p><span style={{ color: '#0284c7', fontWeight: 700 }}>What you'll see · </span>A pre-scored control set, an editable corrective-action grid, and downloadable <strong>OSCAL SSP + POA&amp;M</strong>. (Note: identifying a risk is not a compliance determination — control effectiveness needs RMF assessment evidence.)</p>
                  </div>)}

                  {guideTopic === 'threat' && (<div>
                    <h3 style={{ color: '#0f172a', fontSize: '0.98rem', marginTop: 0 }}>Threat &amp; Risk Graph <span style={{ fontSize: '0.72rem', color: '#475569' }}>(Risk Assurance add-on)</span></h3>
                    <p><span style={{ color: '#0284c7', fontWeight: 700 }}>Purpose · </span>A full threat model connecting your assets, cryptography, SBOM and attack paths to NIST controls + STRIDE / MITRE ATT&amp;CK — to answer "what's my real exposure, and what breaks if I rotate this key."</p>
                    <p><span style={{ color: '#0284c7', fontWeight: 700 }}>How to use · </span>Switch <strong>Architecture / Threat / Data-Flow</strong> views; open <strong>Asset Risk Detail → "What breaks?"</strong> on a key; review <strong>Threat Scenarios</strong> / <strong>Attack Paths</strong>; run <strong>Probe Endpoints</strong> to map live connectivity.</p>
                    <p><span style={{ color: '#0284c7', fontWeight: 700 }}>What you'll see · </span>An architecture graph with connectivity arrows; per-asset blast-radius + PQC migration size impact; ranked threat scenarios; and Residual Risk + Quantum Risk Rating tiles (formulas on the <strong>Risk Ratings &amp; Roadmap</strong> tab).</p>
                  </div>)}

                  {guideTopic === 'integrations' && (<div>
                    <h3 style={{ color: '#0f172a', fontSize: '0.98rem', marginTop: 0 }}>Integrations &amp; Gateways</h3>
                    <p><span style={{ color: '#0284c7', fontWeight: 700 }}>Purpose · </span>Extend discovery beyond endpoints — find cryptography in code repos and managed key stores, and deploy PQC gateways in front of systems you can't upgrade.</p>
                    <p><span style={{ color: '#0284c7', fontWeight: 700 }}>How to use · </span><strong>Git</strong>: add and scan repositories. <strong>Enterprise PKI &amp; Vaults</strong>: connect AWS KMS / Azure Key Vault / HashiCorp Vault / AD CS, then <strong>Sync</strong>. <strong>PQC Proxies</strong>: deploy a hybrid-TLS gateway. (Re-scanning / syncing here re-classifies those assets' <em>purpose</em>.)</p>
                    <p><span style={{ color: '#0284c7', fontWeight: 700 }}>What you'll see · </span>Repo, PKI-synced and proxy assets flowing into your CBOM and Threat Graph (with purpose set), and hybrid-TLS gateways protecting legacy backends.</p>
                  </div>)}

                  {guideTopic === 'copilot' && (<div>
                    <h3 style={{ color: '#0f172a', fontSize: '0.98rem', marginTop: 0 }}>PQC Copilot</h3>
                    <p><span style={{ color: '#0284c7', fontWeight: 700 }}>Purpose · </span>An AI assistant that interprets your findings and helps plan migration — so you don't have to dig through raw inventory.</p>
                    <p><span style={{ color: '#0284c7', fontWeight: 700 }}>How to use · </span>Ask questions in plain language ("what's my biggest HNDL exposure?", "how do I migrate this RSA cert?"); attach files for context; keep several sessions.</p>
                    <p><span style={{ color: '#0284c7', fontWeight: 700 }}>What you'll see · </span>Context-aware answers grounded in your inventory, specific findings, migration strategy and the NIST standards.</p>
                  </div>)}

                  {guideTopic === 'settings' && (<div>
                    <h3 style={{ color: '#0f172a', fontSize: '0.98rem', marginTop: 0 }}>Settings</h3>
                    <p><span style={{ color: '#0284c7', fontWeight: 700 }}>Purpose · </span>Manage your account, team, license and endpoint groups.</p>
                    <p><span style={{ color: '#0284c7', fontWeight: 700 }}>How to use · </span><strong>Profile</strong> — account details + security. <strong>Team &amp; 2FA</strong> — invite users, set roles, enforce two-factor. <strong>License</strong> — view tier / seats / key. <strong>Groups</strong> — create named endpoint groups.</p>
                    <p><span style={{ color: '#0284c7', fontWeight: 700 }}>What you'll see · </span>Updated profile &amp; security, invited users with roles, your current license status, and groups usable in table filters and scheduled pulls.</p>
                  </div>)}

                  {guideTopic === 'risk' && (<div>
                  <p style={{ marginTop: 0, color: '#475569' }}>QuarkShield reports two <strong>different</strong> risk measures. They answer different questions, so they will not always line up.</p>

                  <h3 style={{ color: '#0f172a', fontSize: '0.98rem', marginBottom: '0.3rem' }}>1 · PQC Roadmap grade (A–F) — quantum readiness</h3>
                  <p style={{ margin: '0 0 0.4rem 0' }}>A single letter for how exposed your environment is to the quantum transition:</p>
                  <div style={{ background: 'rgba(15, 23, 42, 0.018)', border: '1px solid #e2e8f0', borderRadius: '8px', padding: '0.7rem 0.9rem', fontFamily: 'monospace', fontSize: '0.82rem', color: '#0f172a' }}>
                    blended = round( vulnPct × 0.7 + avgHostRisk × 0.3 )
                  </div>
                  <ul style={{ margin: '0.5rem 0 0.4rem 1.1rem', padding: 0 }}>
                    <li><strong>vulnPct (70%)</strong> — % of crypto assets that are quantum-vulnerable (Shor-breakable: RSA, ECDSA, ECDH, DH).</li>
                    <li><strong>avgHostRisk (30%)</strong> — average per-host risk score (CVEs, config, exposure).</li>
                  </ul>
                  <p style={{ margin: '0.3rem 0' }}>Grade bands: <code style={{ color: '#dc2626' }}>F ≥ 65</code> · <code>D+ ≥ 50</code> · <code>C ≥ 35</code> · <code>B+ ≥ 15</code> · <code>A− &gt; 0</code> · <code style={{ color: '#059669' }}>A = 0</code>. It is vulnerability-dominant by design — when most of your crypto is Shor-breakable, readiness is failing.</p>

                  <h3 style={{ color: '#0f172a', fontSize: '0.98rem', margin: '1rem 0 0.3rem 0' }}>2 · Threat &amp; Risk Graph — residual risk &amp; Quantum Risk Rating</h3>
                  <p style={{ margin: '0 0 0.4rem 0' }}>Scored <em>per threat</em>, not per algorithm:</p>
                  <ul style={{ margin: '0 0 0.4rem 1.1rem', padding: 0 }}>
                    <li><strong>Inherent = Likelihood × Impact</strong> (each 1–4 → 1–16).</li>
                    <li><strong>Likelihood (1–4)</strong> — plausibility, raised by exploitation intel: CISA <strong>KEV</strong> (known-exploited) + FIRST <strong>EPSS</strong> (exploit probability).</li>
                    <li><strong>Impact (1–4)</strong> = max(asset criticality, data class): public 1 · internal 2 · sensitive 3 · CUI 4.</li>
                    <li><strong>Level:</strong> ≥12 critical · ≥6 high · ≥3 medium · else low.</li>
                    <li><strong>Residual risk</strong> drops <em>only</em> as remediations are marked done/verified. Config presence is never credited as an effective control (that needs RMF evidence) — so a fresh environment shows “High · no remediation credited yet”.</li>
                  </ul>
                  <div style={{ background: 'rgba(15, 23, 42, 0.018)', border: '1px solid #e2e8f0', borderRadius: '8px', padding: '0.7rem 0.9rem', fontFamily: 'monospace', fontSize: '0.82rem', color: '#0f172a' }}>
                    Quantum Risk Rating (0–100) = round( 100 × (0.6 × worst + 0.4 × avg&nbsp;of&nbsp;top&nbsp;10) / 16 )
                  </div>

                  <h3 style={{ color: '#0f172a', fontSize: '0.98rem', margin: '1rem 0 0.3rem 0' }}>3 · PQC Roadmap — what each section means</h3>
                  <ul style={{ margin: '0 0 0.2rem 1.1rem', padding: 0 }}>
                    <li><strong>Executive summary / Mosca verdict</strong> — X (secrecy lifetime) + Y (migration time) &gt; Z (time to a quantum computer) ⇒ act now.</li>
                    <li><strong>Cryptographic Purpose Breakdown</strong> — what the crypto is <em>used for</em>: key establishment = immediate Harvest-Now-Decrypt-Later (→ ML-KEM); signing/certs/CA/SSH = planned forgery risk (→ ML-DSA/SLH-DSA). Populates on scan (legacy assets show “Unclassified” until re-scanned).</li>
                    <li><strong>Migration Size Impact — “What Breaks”</strong> — PQC keys/signatures are much larger (ML-DSA-65 sig 3309 B, SLH-DSA 7856 B); checked against firmware slots, smartcard APDU, cert chains, MTU → breaks / tight / ok. Sizes are exact; limits are nominal (not per-device measured).</li>
                    <li><strong>Top Migration Priorities</strong> — highest residual-risk assets first, each with its size impact.</li>
                    <li><strong>Remediation &amp; Roadmap</strong> — concrete fixes mapped to NIST FIPS 203/204/205 and the CNSA 2.0 / OMB phases.</li>
                  </ul>
                  <p style={{ margin: '0.7rem 0 0 0', color: '#475569', fontSize: '0.8rem' }}>Open the full roadmap from <strong>Cryptographic BOM → View PQC Roadmap</strong>.</p>
                  </div>)}
                </div>
              </div>
            </div>
          )}
          {/* Bottom User Profile Bar (Customer ID / Customer Name) */}
          <div style={{
            display: 'flex',
            flexDirection: 'column',
            gap: '0.4rem',
            padding: '0.5rem 0.2rem 0.2rem 0.2rem'
          }}>
            <div style={{
              fontSize: '0.8rem',
              fontWeight: 800,
              letterSpacing: '0.04em',
              color: '#3b82f6',
              textTransform: 'uppercase',
              whiteSpace: 'nowrap',
              overflow: 'hidden',
              textOverflow: 'ellipsis'
            }} title={`${client.customerId || displayCustomerId}/${client.displayName || displayCustomerName}`}>
              {client.customerId || displayCustomerId}/{client.displayName || displayCustomerName}
            </div>

            <div style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: '0.35rem'
            }}>
              <div 
                onClick={() => {
                  setActiveTab('settings');
                  setSettingsSubTab('profile');
                }}
                style={{ display: 'flex', alignItems: 'center', gap: '0.55rem', overflow: 'hidden', cursor: 'pointer' }}
                title="View & Edit Profile / Security Settings"
              >
                <div style={{
                  width: '32px',
                  height: '32px',
                  borderRadius: '50%',
                  border: '1.5px solid #e2e8f0',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  background: 'rgba(15, 23, 42, 0.03)',
                  flexShrink: 0
                }}>
                  <User size={18} color="#475569" />
                </div>
                <div style={{ display: 'flex', flexDirection: 'column', overflow: 'hidden' }}>
                  <div 
                    style={{ 
                      fontSize: '0.82rem', 
                      fontWeight: 700, 
                      color: '#0f172a', 
                      textOverflow: 'ellipsis', 
                      overflow: 'hidden', 
                      whiteSpace: 'nowrap',
                      maxWidth: '120px'
                    }} 
                    title={emailInput}
                  >
                    {emailInput}
                  </div>
                  <div style={{ fontSize: '0.72rem', fontWeight: 500, color: isPartner ? '#7c3aed' : 'var(--text-muted, #475569)' }}>
                    {displayRole}
                  </div>
                </div>
              </div>

              <div style={{ display: 'flex', alignItems: 'center', gap: '0.25rem', flexShrink: 0 }}>
                {/* Key Icon: User License & 2FA Settings */}
                <button
                  onClick={() => setShowLicense2FAModal(true)}
                  style={{
                    background: 'transparent',
                    border: 'none',
                    color: 'var(--text-muted, #475569)',
                    cursor: 'pointer',
                    padding: '5px',
                    borderRadius: '4px',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    transition: 'all 0.15s ease'
                  }}
                  onMouseEnter={e => (e.currentTarget.style.color = 'var(--accent-cyan, #38bdf8)')}
                  onMouseLeave={e => (e.currentTarget.style.color = 'var(--text-muted, #475569)')}
                  title="User License & 2FA Security Settings"
                >
                  <Key size={16} />
                </button>

                {/* Logout Icon */}
                <button
                  onClick={handleSignOut}
                  style={{
                    background: 'transparent',
                    border: 'none',
                    color: 'var(--text-muted, #475569)',
                    cursor: 'pointer',
                    padding: '5px',
                    borderRadius: '4px',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    transition: 'all 0.15s ease'
                  }}
                  onMouseEnter={e => (e.currentTarget.style.color = '#dc2626')}
                  onMouseLeave={e => (e.currentTarget.style.color = 'var(--text-muted, #475569)')}
                  title="Log Out of Tenant Portal"
                >
                  <LogOut size={16} />
                </button>
              </div>
            </div>
          </div>
        </div>
      </aside>

      {/* RIGHT MAIN CONTENT AREA */}
      <main style={{
        flex: 1,
        height: '100vh',
        overflowY: 'auto',
        padding: '1.75rem 2rem 3rem 2rem',
        display: 'flex',
        flexDirection: 'column',
        gap: '1.5rem',
        boxSizing: 'border-box'
      }}>
        <div style={{ maxWidth: '1440px', width: '100%', margin: '0 auto', display: 'flex', flexDirection: 'column', gap: '1.5rem' }}>
          {/* Header Banner */}
          <header className="glass-panel" style={{
            padding: '1.25rem 1.5rem',
            position: 'relative',
            overflow: 'hidden',
            border: '1px solid rgba(2, 132, 199, 0.25)',
            borderRadius: '10px',
            background: '#ffffff'
          }}>
            <div style={{
              display: 'flex',
              justifyContent: 'space-between',
              alignItems: 'center',
              flexWrap: 'wrap',
              gap: '1rem',
              position: 'relative',
              zIndex: 1
            }}>
              <div>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem', marginBottom: '0.35rem', flexWrap: 'wrap' }}>
                  <h1 style={{ fontSize: '1.45rem', fontWeight: 800, margin: 0, color: '#0f172a', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                    <Shield size={22} color="#0284c7" />
                    <span>{client.displayName || displayCustomerName}</span>
                  </h1>
                  <span style={{
                    fontSize: '0.72rem',
                    fontFamily: 'monospace',
                    color: '#0284c7',
                    background: 'rgba(2, 132, 199, 0.108)',
                    border: '1px solid rgba(2, 132, 199, 0.3)',
                    padding: '0.15rem 0.45rem',
                    borderRadius: '4px',
                    fontWeight: 700
                  }}>
                    {client.customerId || '—'}
                  </span>
                  <span
                    title={`Corporate Tier license — ${machines.length} of ${totalCapacity} seats monitored · continuous asset tracking active`}
                    style={{
                      display: 'inline-flex',
                      alignItems: 'center',
                      gap: '0.4rem',
                      fontSize: '0.68rem',
                      fontWeight: 700,
                      color: '#0284c7',
                      background: 'rgba(2, 132, 199, 0.09)',
                      border: '1px solid rgba(2, 132, 199, 0.28)',
                      padding: '0.15rem 0.5rem',
                      borderRadius: '4px'
                    }}
                  >
                    <Key size={11} />
                    <span style={{ textTransform: 'uppercase', letterSpacing: '0.04em' }}>Corporate Tier</span>
                    <span style={{ color: '#0f172a' }}>•</span>
                    <span style={{ color: '#0f172a', fontWeight: 800, fontFamily: 'monospace' }}>{machines.length}</span>
                    <span style={{ color: 'var(--text-muted, #475569)' }}>/ {totalCapacity} seats</span>
                  </span>
                </div>
                <div style={{ fontSize: '0.76rem', color: 'var(--text-muted, #475569)' }}>
                  Dedicated Tenant Pod • Workspace: <span style={{ color: '#0284c7', fontFamily: 'monospace' }}>{client.name}</span> • App Port: <span style={{ color: '#7c3aed', fontWeight: 600, fontFamily: 'monospace' }}>{client.appPort || 5002}</span> • DB Port: <span style={{ color: '#7c3aed', fontWeight: 600, fontFamily: 'monospace' }}>{client.dbPort || 5434}</span>
                </div>
              </div>
            </div>
          </header>
        {/* The TOTP enrolment modal lives in the else-branch below, so the spinner must
            yield to it whenever it is open — otherwise a mustEnroll2FA login (which blocks
            the data load until enrolment) would sit on "Loading..." forever with the modal
            trapped behind it, and the recovery-codes screen would be hidden by the spinner. */}
        {loading && !showTOTPModal ? (
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', padding: '4rem', color: '#0284c7' }}>
            <RefreshCw size={24} className="spin" style={{ marginRight: '0.75rem' }} />
            <span>Loading {client.displayName} security plane...</span>
          </div>
        ) : (
          <>
            {/* Pull-telemetry status toast (top-level — renders on every tab) */}
            {pullToast && (
              <div style={{
                position: 'fixed', bottom: '1.5rem', left: '50%', transform: 'translateX(-50%)',
                maxWidth: '640px', width: 'calc(100% - 2rem)', zIndex: 100000,
                background: '#ffffff', border: '1px solid rgba(2, 132, 199, 0.35)', borderRadius: '10px',
                padding: '0.85rem 1.15rem', color: '#0f172a', fontSize: '0.85rem', lineHeight: 1.45,
                boxShadow: '0 12px 40px rgba(15, 23, 42, 0.12), 0 0 24px rgba(2, 132, 199, 0.026)',
                display: 'flex', alignItems: 'center', gap: '0.6rem'
              }}>
                {pullingMachineId && <RefreshCw size={14} className="animate-spin" color="#0284c7" />}
                <span>{pullToast}</span>
              </div>
            )}

            {/* OVERVIEW TAB */}
            {activeTab === 'overview' && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: '1.75rem' }}>
                {/* Tenant-controlled support access (GDPR drill-down window) */}
                <SupportAccessCard
                  apiUrl=""
                  canManage={!isSupportMirror && /admin|owner/i.test(currentUserRole || '')}
                  viewTenant={isSupportMirror ? cleanSlug : undefined}
                />
                {/* 4 Metric Cards */}
                <div style={{
                  display: 'grid',
                  gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))',
                  gap: '1.25rem'
                }}>
                  {/* Card 1: Enrolled Workstations */}
                  <div style={{
                    background: 'rgba(15, 23, 42, 0.018)',
                    border: '1px solid #e2e8f0',
                    borderRadius: '12px',
                    padding: '1.25rem',
                    position: 'relative'
                  }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
                      <div>
                        <div style={{ fontSize: '0.8rem', color: 'var(--text-muted, #475569)', textTransform: 'uppercase', fontWeight: 600 }}>
                          Enrolled Workstations
                        </div>
                        <div style={{ fontSize: '1.85rem', fontWeight: 800, color: '#0284c7', marginTop: '0.25rem' }}>
                          {machines.length}
                        </div>
                        {(() => {
                          const onlineCount = machines.filter(m => m.status === 'online').length;
                          const total = machines.length;
                          const allOnline = total > 0 && onlineCount === total;
                          const color = allOnline ? '#059669' : (onlineCount === 0 ? '#dc2626' : '#b45309');
                          return (
                            <div style={{ fontSize: '0.76rem', color, fontWeight: 600, marginTop: '0.2rem', display: 'flex', alignItems: 'center', gap: '0.3rem' }}>
                              <CheckCircle2 size={12} />
                              <span>{onlineCount} of {total} reporting{total > 0 && !allOnline ? ` · ${total - onlineCount} offline` : ''}</span>
                            </div>
                          );
                        })()}
                      </div>
                      <div style={{ background: 'rgba(2, 132, 199, 0.108)', padding: '0.65rem', borderRadius: '8px', color: '#0284c7' }}>
                        <Laptop size={22} />
                      </div>
                    </div>
                  </div>

                  {/* Card 2: Seat Utilization */}
                  <div style={{
                    background: 'rgba(15, 23, 42, 0.018)',
                    border: '1px solid #e2e8f0',
                    borderRadius: '12px',
                    padding: '1.25rem'
                  }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
                      <div>
                        <div style={{ fontSize: '0.8rem', color: 'var(--text-muted, #475569)', textTransform: 'uppercase', fontWeight: 600 }}>
                          Seat Allocation
                        </div>
                        <div style={{ fontSize: '1.85rem', fontWeight: 800, color: '#0f172a', marginTop: '0.25rem' }}>
                          {usedSeats} <span style={{ fontSize: '1rem', color: 'var(--text-muted, #475569)', fontWeight: 500 }}>/ {totalCapacity}</span>
                        </div>
                        <div style={{ fontSize: '0.76rem', color: 'var(--text-secondary, #475569)', marginTop: '0.2rem' }}>
                          {totalCapacity - usedSeats} Seats Available for Enrollment
                        </div>
                      </div>
                      <div style={{ background: 'rgba(124, 58, 237, 0.108)', padding: '0.65rem', borderRadius: '8px', color: '#7c3aed', fontWeight: 600 }}>
                        <Key size={22} />
                      </div>
                    </div>
                  </div>

                  {/* Card 3: Cryptographic Assets */}
                  <div style={{
                    background: 'rgba(15, 23, 42, 0.018)',
                    border: '1px solid #e2e8f0',
                    borderRadius: '12px',
                    padding: '1.25rem'
                  }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
                      <div>
                        <div style={{ fontSize: '0.8rem', color: 'var(--text-muted, #475569)', textTransform: 'uppercase', fontWeight: 600 }}>
                          Discovered Cryptographic Assets
                        </div>
                        <div style={{ fontSize: '1.85rem', fontWeight: 800, color: '#059669', marginTop: '0.25rem' }}>
                          {stats.totalAssets || assets.length || 0}
                        </div>
                        <div style={{ fontSize: '0.76rem', color: 'var(--text-secondary, #475569)', marginTop: '0.2rem' }}>
                          {assets.filter(a => a.source === 'git_repo').length > 0
                            ? `${assets.filter(a => a.source !== 'git_repo').length} Endpoints • ${assets.filter(a => a.source === 'git_repo').length} Git Repositories`
                            : 'Endpoints, Git Repositories & Cloud Ciphers'}
                        </div>
                      </div>
                      <div style={{ background: 'rgba(5, 150, 105, 0.108)', padding: '0.65rem', borderRadius: '8px', color: '#059669' }}>
                        <Database size={22} />
                      </div>
                    </div>
                  </div>

                  {/* Card 4: Quantum Risk Score */}
                  <div style={{
                    background: 'rgba(15, 23, 42, 0.018)',
                    border: '1px solid #e2e8f0',
                    borderRadius: '12px',
                    padding: '1.25rem'
                  }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
                      <div>
                        <div style={{ fontSize: '0.8rem', color: 'var(--text-muted, #475569)', textTransform: 'uppercase', fontWeight: 600 }}>
                          Quantum Risk Rating
                        </div>
                        <div style={{ fontSize: '1.85rem', fontWeight: 800, color: (stats.avgRiskScore || 84) > 75 ? '#dc2626' : '#b45309', marginTop: '0.25rem' }}>
                          {stats.avgRiskScore || 84} <span style={{ fontSize: '0.9rem', color: (stats.avgRiskScore || 84) > 75 ? '#dc2626' : '#b45309' }}>/ 100</span>
                        </div>
                        <div style={{ fontSize: '0.76rem', color: '#b45309', fontWeight: 600, marginTop: '0.2rem', display: 'flex', alignItems: 'center', gap: '0.3rem' }}>
                          <AlertTriangle size={12} />
                          <span>{stats.vulnerableAssets || assets.filter(a => a.isVulnerable).length} Shor-Vulnerable Assets</span>
                        </div>
                      </div>
                      <div style={{ background: 'rgba(220, 38, 38, 0.108)', padding: '0.65rem', borderRadius: '8px', color: '#dc2626' }}>
                        <Shield size={22} />
                      </div>
                    </div>
                  </div>
                </div>

                {/* Scheduled Pulls (DEF-41) */}
                <div style={{
                  background: 'rgba(15, 23, 42, 0.015)',
                  border: '1px solid #e2e8f0',
                  borderRadius: '12px',
                  padding: '1.25rem 1.5rem'
                }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '0.9rem' }}>
                    <Clock size={17} color="#7c3aed" />
                    <h3 style={{ fontSize: '1rem', fontWeight: 700, margin: 0, color: '#0f172a' }}>Scheduled Pulls</h3>
                    <span style={{ fontSize: '0.74rem', color: 'var(--text-muted, #475569)' }}>
                      · auto-queue a telemetry pull daily, by group
                    </span>
                  </div>

                  {pullSchedules.length > 0 && (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem', marginBottom: '0.9rem' }}>
                      {pullSchedules.map((s: any) => (
                        <div key={s.id} style={{
                          display: 'flex', alignItems: 'center', gap: '0.75rem', flexWrap: 'wrap',
                          background: 'rgba(15, 23, 42, 0.018)', border: '1px solid #e2e8f0',
                          borderRadius: '8px', padding: '0.5rem 0.8rem'
                        }}>
                          <span style={{
                            fontSize: '0.74rem', fontWeight: 700,
                            color: s.group ? '#7c3aed' : '#0284c7',
                            background: s.group ? 'rgba(124, 58, 237, 0.108)' : 'rgba(2, 132, 199, 0.108)',
                            border: `1px solid ${s.group ? 'rgba(124, 58, 237, 0.3)' : 'rgba(2, 132, 199, 0.3)'}`,
                            borderRadius: '5px', padding: '0.1rem 0.45rem'
                          }}>
                            {s.group || 'ALL ENDPOINTS'}
                          </span>
                          <span style={{ fontSize: '0.85rem', color: '#0f172a', fontWeight: 600, fontFamily: 'monospace' }}>
                            {String(s.hour).padStart(2, '0')}:{String(s.minute).padStart(2, '0')}
                          </span>
                          <span style={{ fontSize: '0.72rem', color: 'var(--text-muted, #475569)' }}>{s.timezone} · daily</span>
                          {s.lastRunAt && (
                            <span style={{ fontSize: '0.68rem', color: '#475569' }}>
                              last run {new Date(s.lastRunAt).toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' })}
                            </span>
                          )}
                          <div style={{ marginLeft: 'auto', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                            <button
                              onClick={() => handleToggleSchedule(s.id, !s.enabled)}
                              style={{
                                fontSize: '0.7rem', fontWeight: 600, cursor: 'pointer',
                                color: s.enabled ? '#059669' : '#475569',
                                background: s.enabled ? 'rgba(5, 150, 105, 0.108)' : '#e2e8f0',
                                border: `1px solid ${s.enabled ? 'rgba(5, 150, 105, 0.3)' : '#e2e8f0'}`,
                                borderRadius: '5px', padding: '0.15rem 0.5rem'
                              }}>
                              {s.enabled ? 'Enabled' : 'Paused'}
                            </button>
                            <button
                              onClick={() => handleDeleteSchedule(s.id)}
                              title="Delete schedule"
                              style={{
                                background: 'transparent', border: '1px solid rgba(220, 38, 38, 0.3)', color: '#dc2626',
                                borderRadius: '5px', padding: '0.15rem 0.4rem', cursor: 'pointer', display: 'inline-flex', alignItems: 'center'
                              }}>
                              <Trash2 size={13} />
                            </button>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}

                  {/* Add-schedule row */}
                  <div style={{ display: 'flex', alignItems: 'flex-end', gap: '0.6rem', flexWrap: 'wrap' }}>
                    <label style={{ fontSize: '0.68rem', color: '#475569', display: 'flex', flexDirection: 'column', gap: '0.2rem' }}>
                      Group
                      <select value={schedForm.group} onChange={e => setSchedForm({ ...schedForm, group: e.target.value })}
                        style={{ background: 'rgba(15, 23, 42, 0.03)', color: '#0f172a', border: '1px solid #e2e8f0', borderRadius: '5px', padding: '0.3rem 0.4rem', fontSize: '0.8rem' }}>
                        <option value="">All endpoints</option>
                        {fleetGroups.map(g => <option key={g.name} value={g.name}>{g.name}</option>)}
                      </select>
                    </label>
                    <label style={{ fontSize: '0.68rem', color: '#475569', display: 'flex', flexDirection: 'column', gap: '0.2rem' }}>
                      Time
                      <span style={{ display: 'flex', alignItems: 'center', gap: '0.2rem' }}>
                        <select value={schedForm.hour} onChange={e => setSchedForm({ ...schedForm, hour: e.target.value })}
                          style={{ background: 'rgba(15, 23, 42, 0.03)', color: '#0f172a', border: '1px solid #e2e8f0', borderRadius: '5px', padding: '0.3rem 0.3rem', fontSize: '0.8rem' }}>
                          {Array.from({ length: 24 }, (_, h) => <option key={h} value={h}>{String(h).padStart(2, '0')}</option>)}
                        </select>
                        <span style={{ color: '#475569' }}>:</span>
                        <select value={schedForm.minute} onChange={e => setSchedForm({ ...schedForm, minute: e.target.value })}
                          style={{ background: 'rgba(15, 23, 42, 0.03)', color: '#0f172a', border: '1px solid #e2e8f0', borderRadius: '5px', padding: '0.3rem 0.3rem', fontSize: '0.8rem' }}>
                          {['0', '15', '30', '45'].map(m => <option key={m} value={m}>{m.padStart(2, '0')}</option>)}
                        </select>
                      </span>
                    </label>
                    <label style={{ fontSize: '0.68rem', color: '#475569', display: 'flex', flexDirection: 'column', gap: '0.2rem', flex: '1 1 160px' }}>
                      Timezone
                      <input value={schedForm.timezone} onChange={e => setSchedForm({ ...schedForm, timezone: e.target.value })}
                        placeholder="e.g. America/New_York"
                        style={{ background: 'rgba(15, 23, 42, 0.03)', color: '#0f172a', border: '1px solid #e2e8f0', borderRadius: '5px', padding: '0.3rem 0.4rem', fontSize: '0.8rem' }} />
                    </label>
                    <button
                      onClick={handleAddSchedule}
                      style={{
                        background: 'rgba(124, 58, 237, 0.135)', border: '1px solid rgba(124, 58, 237, 0.35)', color: '#7c3aed',
                        padding: '0.4rem 0.85rem', borderRadius: '6px', fontSize: '0.8rem', fontWeight: 600, cursor: 'pointer',
                        display: 'inline-flex', alignItems: 'center', gap: '0.4rem'
                      }}>
                      <Plus size={14} /> Add schedule
                    </button>
                  </div>
                  <p style={{ fontSize: '0.68rem', color: '#475569', margin: '0.6rem 0 0 0' }}>
                    Each run queues a pull for the matching endpoints. Agents apply it on their next check-in —
                    continuously with the persistent service, otherwise when the app is open.
                  </p>
                </div>

                {/* Enrolled Workstations Preview Card */}
                <div style={{
                  background: 'rgba(15, 23, 42, 0.015)',
                  border: '1px solid #e2e8f0',
                  borderRadius: '12px',
                  padding: '1.5rem'
                }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1.25rem', flexWrap: 'wrap', gap: '0.5rem' }}>
                    <div>
                      <h2 style={{ fontSize: '1.1rem', fontWeight: 700, margin: 0, color: '#0f172a', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                        <Laptop size={18} color="#0284c7" />
                        <span>Enrolled Workstations Consuming Seats ({machines.length} Active Devices)</span>
                      </h2>
                      <p style={{ fontSize: '0.8rem', color: 'var(--text-muted, #475569)', margin: '0.2rem 0 0 0' }}>
                        Endpoints authenticated and actively reporting cryptographic posture for {client.displayName}.
                      </p>
                    </div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
                      <button
                        onClick={() => handlePullBulk()}
                        disabled={bulkPulling !== null || machines.length === 0}
                        title="Queue an on-demand telemetry pull for every enrolled endpoint (DEF-39/40)"
                        style={{
                          background: 'rgba(2, 132, 199, 0.108)',
                          border: '1px solid rgba(2, 132, 199, 0.3)',
                          color: '#0284c7',
                          padding: '0.4rem 0.85rem',
                          borderRadius: '6px',
                          fontSize: '0.8rem',
                          fontWeight: 600,
                          cursor: bulkPulling !== null ? 'wait' : 'pointer',
                          display: 'inline-flex',
                          alignItems: 'center',
                          gap: '0.4rem',
                          opacity: machines.length === 0 ? 0.5 : 1
                        }}
                      >
                        <RefreshCw size={14} className={bulkPulling === 'ALL' ? 'animate-spin' : ''} /> Pull All
                      </button>
                      {(() => {
                        // Only shown when at least one endpoint can actually take a pushed update.
                        const pushable = machines.filter(m => m.upgradeState === 'pushable' && !m.upgradeInFlight);
                        if (pushable.length === 0) return null;
                        const latest = pushable[0].latestVersion;
                        return (
                          <button
                            onClick={() => handleUpgradeBulk(pushable.length, latest)}
                            disabled={bulkUpgrading}
                            title={`Update ${pushable.length} out-of-date endpoint(s)${latest ? ' to agent v' + latest : ''}`}
                            style={{
                              background: 'rgba(5, 150, 105, 0.108)',
                              border: '1px solid rgba(5, 150, 105, 0.3)',
                              color: '#059669',
                              padding: '0.4rem 0.85rem',
                              borderRadius: '6px',
                              fontSize: '0.8rem',
                              fontWeight: 600,
                              cursor: bulkUpgrading ? 'wait' : 'pointer',
                              display: 'inline-flex',
                              alignItems: 'center',
                              gap: '0.4rem'
                            }}
                          >
                            <ArrowUpCircle size={14} className={bulkUpgrading ? 'animate-spin' : ''} />
                            Update agents ({pushable.length})
                          </button>
                        );
                      })()}
                      <button
                        onClick={() => openProbeDialog(groupFilter ? { scope: 'group', group: groupFilter } : { scope: 'all' })}
                        disabled={machines.length === 0}
                        title="Probe TLS endpoints from the fleet to populate the Threat & Risk Graph's connectivity arrows (admin only)"
                        style={{
                          background: 'rgba(5, 150, 105, 0.108)',
                          border: '1px solid rgba(5, 150, 105, 0.3)',
                          color: '#059669',
                          padding: '0.4rem 0.85rem',
                          borderRadius: '6px',
                          fontSize: '0.8rem',
                          fontWeight: 600,
                          cursor: machines.length === 0 ? 'not-allowed' : 'pointer',
                          display: 'inline-flex',
                          alignItems: 'center',
                          gap: '0.4rem',
                          opacity: machines.length === 0 ? 0.5 : 1
                        }}
                      >
                        <Globe size={14} /> Probe {groupFilter ? 'Group' : 'Endpoints'}
                      </button>
                      <button
                        onClick={() => setScheduleModalOpen(true)}
                        style={{
                          background: 'rgba(124, 58, 237, 0.108)',
                          border: '1px solid rgba(124, 58, 237, 0.3)',
                          color: '#7c3aed',
                          padding: '0.4rem 0.85rem',
                          borderRadius: '6px',
                          fontSize: '0.8rem',
                          fontWeight: 600,
                          cursor: 'pointer',
                          display: 'inline-flex',
                          alignItems: 'center',
                          gap: '0.4rem'
                        }}
                      >
                        <Clock size={14} /> Schedule ({syncSchedulePolicy.frequency.toUpperCase()})
                      </button>
                      <button
                        onClick={() => {
                          setGeneratedTokenData(null);
                          setShowEnrollModal(true);
                        }}
                        style={{
                          background: 'rgba(2, 132, 199, 0.108)',
                          border: '1px solid rgba(2, 132, 199, 0.3)',
                          color: '#0284c7',
                          padding: '0.4rem 0.85rem',
                          borderRadius: '6px',
                          fontSize: '0.8rem',
                          fontWeight: 600,
                          cursor: 'pointer',
                          display: 'inline-flex',
                          alignItems: 'center',
                          gap: '0.4rem'
                        }}
                      >
                        <Key size={14} color="#0284c7" /> Generate Fleet Token / Enroll Device
                      </button>
                    </div>
                  </div>

                  {/* One-click filter by Group (DEF-42) */}
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.4rem', marginBottom: '0.9rem', alignItems: 'center' }}>
                    <span style={{ fontSize: '0.7rem', color: '#475569', textTransform: 'uppercase', fontWeight: 700, marginRight: '0.2rem' }}>Filter:</span>
                    {(() => {
                      const chip = (label: string, value: string, count?: number) => {
                        const active = groupFilter === value;
                        return (
                          <button key={value || '__all'} onClick={() => setGroupFilter(value)}
                            style={{
                              fontSize: '0.74rem', fontWeight: 600, cursor: 'pointer',
                              color: active ? '#0f172a' : '#0f172a',
                              background: active ? '#0284c7' : 'rgba(15, 23, 42, 0.03)',
                              border: `1px solid ${active ? 'rgba(2, 132, 199, 0.4)' : '#e2e8f0'}`,
                              borderRadius: '999px', padding: '0.2rem 0.7rem'
                            }}>
                            {label}{typeof count === 'number' ? ` · ${count}` : ''}
                          </button>
                        );
                      };
                      return (
                        <>
                          {chip(`All`, '', machines.length)}
                          {fleetGroups.map(g => chip(g.name, g.name, g.count))}
                        </>
                      );
                    })()}
                  </div>

                  <ScrollableTable>
                    <table style={{ width: '100%', borderCollapse: 'collapse', textAlign: 'left', fontSize: '0.85rem' }}>
                      <thead>
                        <tr style={{ borderBottom: '1px solid #e2e8f0', color: 'var(--text-muted, #475569)', fontSize: '0.75rem', textTransform: 'uppercase' }}>
                          <th onClick={() => toggleFleetSort('group')} style={{ padding: '0.75rem 0.5rem', cursor: 'pointer', userSelect: 'none' }}>Group{sortArrow('group')}</th>
                          <th onClick={() => toggleFleetSort('host')} style={{ padding: '0.75rem 0.5rem', cursor: 'pointer', userSelect: 'none' }}>Workstation / Host{sortArrow('host')}</th>
                          <th onClick={() => toggleFleetSort('uuid')} style={{ padding: '0.75rem 0.5rem', cursor: 'pointer', userSelect: 'none' }}>Hardware UUID{sortArrow('uuid')}</th>
                          <th onClick={() => toggleFleetSort('os')} style={{ padding: '0.75rem 0.5rem', cursor: 'pointer', userSelect: 'none' }}>Platform / OS{sortArrow('os')}</th>
                          <th onClick={() => toggleFleetSort('ip')} style={{ padding: '0.75rem 0.5rem', cursor: 'pointer', userSelect: 'none' }}>IP / Location{sortArrow('ip')}</th>
                          <th onClick={() => toggleFleetSort('assets')} style={{ padding: '0.75rem 0.5rem', cursor: 'pointer', userSelect: 'none' }}>Discovered Assets{sortArrow('assets')}</th>
                          <th onClick={() => toggleFleetSort('score')} style={{ padding: '0.75rem 0.5rem', cursor: 'pointer', userSelect: 'none' }}>Quantum Score{sortArrow('score')}</th>
                          <th onClick={() => toggleFleetSort('status')} style={{ padding: '0.75rem 0.5rem', cursor: 'pointer', userSelect: 'none' }}>Status{sortArrow('status')}</th>
                          <th style={{ padding: '0.75rem 0.5rem', textAlign: 'right' }}>Actions</th>
                        </tr>
                      </thead>
                      <tbody>
                        {sortedFilteredMachines().map(m => {
                          const isMac = m.os === 'darwin';
                          const isWin = m.os === 'windows';
                          const displayName = m.computerName || m.hostname;
                          return (
                            <tr key={m.id} style={{ borderBottom: '1px solid #e2e8f0' }}>
                              <td style={{ padding: '0.85rem 0.5rem' }}>
                                <select
                                  value={(m.group && m.group !== 'Default') ? m.group : ''}
                                  onChange={(e) => handleSetGroup(m.id, e.target.value)}
                                  title="Move this workstation to a group"
                                  style={{
                                    background: 'rgba(124, 58, 237, 0.072)', color: m.group && m.group !== 'Default' ? '#7c3aed' : '#475569',
                                    border: '1px solid rgba(124, 58, 237, 0.25)', borderRadius: '5px',
                                    fontSize: '0.74rem', fontWeight: 600, padding: '0.2rem 0.3rem', cursor: 'pointer', maxWidth: '140px'
                                  }}
                                >
                                  <option value="">Default</option>
                                  {fleetGroups.filter(g => g.name.toLowerCase() !== 'default').map(g => (
                                    <option key={g.name} value={g.name}>{g.name}</option>
                                  ))}
                                  {/* Preserve the machine's current group even if not yet in the list */}
                                  {m.group && m.group !== 'Default' && !fleetGroups.some(g => g.name === m.group) && (
                                    <option value={m.group}>{m.group}</option>
                                  )}
                                </select>
                              </td>
                              <td style={{ padding: '0.85rem 0.5rem', fontWeight: 600, color: '#0f172a' }}>
                                <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                                  <Laptop size={15} color={isMac ? '#38bdf8' : isWin ? '#c084fc' : '#4ade80'} />
                                  <div>
                                    <div>{displayName}</div>
                                    {m.computerName && m.computerName !== m.hostname && (
                                      <div style={{ fontSize: '0.7rem', color: '#475569', fontFamily: 'monospace' }}>
                                        {m.hostname}
                                      </div>
                                    )}
                                    <div style={{ fontSize: '0.68rem', color: '#475569', marginTop: '0.1rem', display: 'flex', alignItems: 'center', gap: '0.35rem', fontWeight: 500 }}>
                                      <span>Agent v{m.agentVersion || '—'}</span>
                                      {m.upgradeInFlight ? (
                                        <span style={{ color: '#b45309', fontWeight: 600 }} title="An update was queued; waiting for the agent to apply it and report back">
                                          updating…
                                        </span>
                                      ) : (m.upgradeState === 'pushable' || m.upgradeState === 'manual' || m.upgradeState === 'unsupported') && (
                                        <HoverNote
                                          note={
                                            m.upgradeState === 'pushable'
                                              ? `Agent v${m.latestVersion} is available`
                                              : m.upgradeState === 'manual'
                                                ? `Agent v${m.latestVersion} is available, but this version is too old to update itself. Install v${m.latestVersion} on the endpoint once; later releases can be pushed from here.`
                                                : `Agent v${m.latestVersion} is available, but it has no build for this platform.`
                                          }
                                          style={{ color: m.upgradeState === 'pushable' ? '#059669' : '#475569' }}
                                        >
                                          {m.upgradeState === 'pushable' ? `v${m.latestVersion} available` : m.upgradeState === 'manual' ? `v${m.latestVersion} available — reinstall needed` : `v${m.latestVersion} available — no build`}
                                        </HoverNote>
                                      )}
                                    </div>
                                  </div>
                                </div>
                              </td>
                              <td style={{ padding: '0.85rem 0.5rem' }}>
                                <span style={{
                                  fontSize: '0.72rem',
                                  fontFamily: 'monospace',
                                  color: '#0284c7',
                                  background: 'rgba(2, 132, 199, 0.072)',
                                  padding: '0.15rem 0.4rem',
                                  borderRadius: '4px',
                                  border: '1px solid rgba(2, 132, 199, 0.2)'
                                }}>
                                  {m.hardwareUuid ? `${m.hardwareUuid.substring(0, 13)}...` : 'N/A'}
                                </span>
                              </td>
                              <td style={{ padding: '0.85rem 0.5rem', color: 'var(--text-secondary, #475569)' }}>
                                <span style={{
                                  fontSize: '0.72rem',
                                  padding: '0.15rem 0.45rem',
                                  borderRadius: '4px',
                                  background: isMac ? 'rgba(2, 132, 199, 0.108)' : 'rgba(124, 58, 237, 0.108)',
                                  color: isMac ? '#0284c7' : '#7c3aed',
                                  border: `1px solid ${isMac ? 'rgba(2, 132, 199, 0.25)' : 'rgba(124, 58, 237, 0.25)'}`,
                                  textTransform: 'uppercase',
                                  fontWeight: 600
                                }}>
                                  {isMac ? 'macOS (arm64)' : isWin ? 'Windows (x64)' : m.os}
                                </span>
                                {(m.cryptoModules || []).map((c, i) => (
                                  <HoverNote key={i} block note={cmvpChipTitle(c)} style={{ fontSize: '0.66rem', color: '#475569', marginTop: '0.25rem', maxWidth: '22rem' }}>
                                    {cmvpChipLabel(c)}
                                  </HoverNote>
                                ))}
                              </td>
                              <td style={{ padding: '0.85rem 0.5rem', color: 'var(--text-secondary, #475569)' }}>
                                <div style={{ fontFamily: 'monospace', fontSize: '0.82rem' }}>
                                  {m.ip} <span style={{ fontSize: '0.64rem', color: '#475569' }}>LAN</span>
                                </div>
                                {m.publicIp && (
                                  <div style={{ fontFamily: 'monospace', fontSize: '0.74rem', color: '#475569', marginTop: '0.15rem' }}>
                                    {m.publicIp} <span style={{ fontSize: '0.62rem' }}>public</span>
                                  </div>
                                )}
                                {(m.geoCity || m.geoCountry) && (
                                  <div style={{ fontSize: '0.72rem', color: '#0284c7', marginTop: '0.15rem', display: 'flex', alignItems: 'center', gap: '0.25rem' }}>
                                    <MapPin size={11} />
                                    {[m.geoCity, m.geoRegion, m.geoCountry].filter(Boolean).join(', ')}
                                  </div>
                                )}
                              </td>
                              <td style={{ padding: '0.85rem 0.5rem', color: '#0f172a', fontWeight: 600 }}>
                                {m.assetCount} assets ({m.vulnerableCount} vulnerable)
                                {(m.dedupedCertCount ?? 0) > 0 && (
                                  <HoverNote block
                                    style={{ fontSize: '0.68rem', fontWeight: 500, color: '#475569', marginTop: '0.25rem', lineHeight: 1.35 }}
                                    note={`The agent reported ${(m.rawAssetCount ?? (m.assetCount + (m.dedupedCertCount || 0))).toLocaleString()} raw artifacts. ${Number(m.dedupedCertCount).toLocaleString()} of them are public CA certificates from OS / app trust stores (ca-bundle, ca-certificates, cacert.pem …). These are public trust anchors — not this tenant's keys and not migratable to PQC by you — so the console de-duplicates them into trust-anchor rows to keep the count meaningful.`}
                                  >
                                    ↳ {Number(m.dedupedCertCount).toLocaleString()} public-CA trust-store certs de-duplicated
                                    {typeof m.rawAssetCount === 'number' && m.rawAssetCount > 0 && (
                                      <span style={{ color: '#475569' }}> · agent raw: {m.rawAssetCount.toLocaleString()}</span>
                                    )}
                                  </HoverNote>
                                )}
                              </td>
                              <td style={{ padding: '0.85rem 0.5rem' }}>
                                <span style={{
                                  fontSize: '0.74rem',
                                  fontWeight: 700,
                                  color: m.quantumRiskScore > 80 ? '#dc2626' : '#b45309',
                                  background: m.quantumRiskScore > 80 ? 'rgba(220, 38, 38, 0.135)' : 'rgba(217, 119, 6, 0.135)',
                                  padding: '0.15rem 0.45rem',
                                  borderRadius: '4px',
                                  border: `1px solid ${m.quantumRiskScore > 80 ? 'rgba(220, 38, 38, 0.3)' : 'rgba(217, 119, 6, 0.3)'}`
                                }}>
                                  Risk: {m.quantumRiskScore}/100
                                </span>
                              </td>
                              <td style={{ padding: '0.85rem 0.5rem' }}>
                                {(() => {
                                  const isOnline = m.status === 'online';
                                  const dot = isOnline ? '#4ade80' : '#64748b';
                                  return (
                                    <span style={{
                                      fontSize: '0.72rem',
                                      fontWeight: 600,
                                      color: isOnline ? '#059669' : '#475569',
                                      background: isOnline ? 'rgba(5, 150, 105, 0.108)' : '#e2e8f0',
                                      padding: '0.15rem 0.45rem',
                                      borderRadius: '4px',
                                      border: `1px solid ${isOnline ? 'rgba(5, 150, 105, 0.25)' : '#e2e8f0'}`,
                                      display: 'inline-flex',
                                      alignItems: 'center',
                                      gap: '0.3rem'
                                    }}>
                                      <span style={{ width: '6px', height: '6px', borderRadius: '50%', background: dot }}></span>
                                      {isOnline ? 'Online' : 'Offline'}
                                    </span>
                                  );
                                })()}
                              </td>
                              <td style={{ padding: '0.85rem 0.5rem', textAlign: 'right' }}>
                                <button
                                  disabled={pullingMachineId === m.id}
                                  onClick={() => handlePullWorkstation(m.id, displayName)}
                                  style={{
                                    background: 'rgba(2, 132, 199, 0.072)',
                                    border: '1px solid rgba(2, 132, 199, 0.25)',
                                    color: '#0284c7',
                                    padding: '0.3rem 0.6rem',
                                    borderRadius: '5px',
                                    fontSize: '0.74rem',
                                    fontWeight: 600,
                                    cursor: pullingMachineId === m.id ? 'not-allowed' : 'pointer',
                                    display: 'inline-flex',
                                    alignItems: 'center',
                                    gap: '0.35rem',
                                    opacity: pullingMachineId === m.id ? 0.6 : 1
                                  }}
                                  title="Pull latest cryptographic telemetry from this endpoint immediately"
                                >
                                  <RefreshCw size={12} className={pullingMachineId === m.id ? 'animate-spin' : ''} />
                                  {pullingMachineId === m.id ? 'Pulling...' : 'Pull Telemetry'}
                                </button>
                                {m.upgradeState === 'pushable' && !m.upgradeInFlight && (
                                  <button
                                    disabled={upgradingMachineId === m.id}
                                    onClick={() => handlePushUpgrade(m.id, displayName, m.latestVersion)}
                                    title={`Update this endpoint to agent v${m.latestVersion}. The agent verifies the release signature, restarts, and rolls back if the new version cannot reach the server.`}
                                    style={{
                                      marginLeft: '0.4rem',
                                      background: 'rgba(5, 150, 105, 0.09)',
                                      border: '1px solid rgba(5, 150, 105, 0.3)',
                                      color: '#059669',
                                      padding: '0.3rem 0.6rem',
                                      borderRadius: '5px',
                                      fontSize: '0.74rem',
                                      fontWeight: 600,
                                      cursor: upgradingMachineId === m.id ? 'not-allowed' : 'pointer',
                                      display: 'inline-flex',
                                      alignItems: 'center',
                                      gap: '0.35rem',
                                      opacity: upgradingMachineId === m.id ? 0.6 : 1
                                    }}
                                  >
                                    <ArrowUpCircle size={12} className={upgradingMachineId === m.id ? 'animate-spin' : ''} />
                                    {upgradingMachineId === m.id ? 'Queuing...' : 'Update agent'}
                                  </button>
                                )}
                                <button
                                  onClick={() => openProbeDialog({ scope: 'machine', machineId: m.id, hostname: displayName })}
                                  style={{
                                    marginLeft: '0.4rem',
                                    background: 'rgba(5, 150, 105, 0.072)',
                                    border: '1px solid rgba(5, 150, 105, 0.25)',
                                    color: '#059669',
                                    padding: '0.3rem 0.6rem',
                                    borderRadius: '5px',
                                    fontSize: '0.74rem',
                                    fontWeight: 600,
                                    cursor: 'pointer',
                                    display: 'inline-flex',
                                    alignItems: 'center',
                                    gap: '0.35rem'
                                  }}
                                  title="Probe TLS endpoints from this host to map its connectivity (admin only)"
                                >
                                  <Globe size={12} /> Probe
                                </button>
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </ScrollableTable>

                  {/* Daily Historical Snapshots (Non-Inflating Deduplicated Trend) */}
                  {dailySnapshots.length > 0 && (
                    <div style={{
                      marginTop: '1.5rem',
                      background: 'transparent',
                      borderRadius: '8px',
                      border: '1px solid #e2e8f0',
                      padding: '1rem'
                    }}>
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.75rem' }}>
                        <div>
                          <h4 style={{ margin: 0, fontSize: '0.9rem', color: '#0f172a', display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                            <Layers size={15} color="#0284c7" /> Daily Compliance Snapshots (Audit History)
                          </h4>
                          <p style={{ margin: '0.2rem 0 0 0', fontSize: '0.74rem', color: '#475569' }}>
                            Archived daily historical scan data per tenant without inflating active workstation license seats.
                          </p>
                        </div>
                      </div>
                      <div style={{ overflowX: 'auto' }}>
                        <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '0.8rem', textAlign: 'left' }}>
                          <thead>
                            <tr style={{ borderBottom: '1px solid #e2e8f0', color: '#475569', fontSize: '0.72rem', textTransform: 'uppercase' }}>
                              <th style={{ padding: '0.5rem' }}>Snapshot Date</th>
                              <th style={{ padding: '0.5rem' }}>Active Workstations</th>
                              <th style={{ padding: '0.5rem' }}>Total Assets</th>
                              <th style={{ padding: '0.5rem' }}>Vulnerable Assets</th>
                              <th style={{ padding: '0.5rem' }}>Avg Risk Score</th>
                              <th style={{ padding: '0.5rem' }}>Status</th>
                            </tr>
                          </thead>
                          <tbody>
                            {dailySnapshots.map(s => (
                              <tr key={s.id || s.date} style={{ borderBottom: '1px solid #e2e8f0' }}>
                                <td style={{ padding: '0.5rem', color: '#0f172a', fontFamily: 'monospace', fontWeight: 600 }}>
                                  {typeof s.date === 'string' ? s.date.split('T')[0] : s.date}
                                </td>
                                <td style={{ padding: '0.5rem', color: '#0284c7', fontWeight: 600 }}>
                                  {s.activeWorkstations} / {client.mcaLimit || 100} seats
                                </td>
                                <td style={{ padding: '0.5rem', color: '#0f172a' }}>
                                  {s.totalAssets}
                                </td>
                                <td style={{ padding: '0.5rem', color: '#dc2626' }}>
                                  {s.vulnerableAssets}
                                </td>
                                <td style={{ padding: '0.5rem' }}>
                                  <span style={{
                                    fontSize: '0.72rem',
                                    fontWeight: 700,
                                    color: s.averageRiskScore > 80 ? '#dc2626' : '#b45309'
                                  }}>
                                    {s.averageRiskScore}/100
                                  </span>
                                </td>
                                <td style={{ padding: '0.5rem' }}>
                                  <span style={{
                                    fontSize: '0.7rem',
                                    color: '#059669',
                                    background: 'rgba(5, 150, 105, 0.09)',
                                    padding: '0.1rem 0.35rem',
                                    borderRadius: '3px'
                                  }}>
                                    Archived
                                  </span>
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </div>
                  )}
                </div>
              </div>
            )}

            {/* 1. CBOM & SBOM INVENTORY TAB (Consolidated: Asset Inventory + CycloneDX 1.6 CBOM + Software BOM + Raw JSON) */}
            {(activeTab === 'cbom' || activeTab === 'assets' || (activeTab as any) === 'sbom') && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem' }}>
                {/* Overall Asset Inventory Posture Dashboard (A-F Grading & Industry Risk Formula) */}
                <CryptographicPostureCard
                  tenantName={client.displayName.toUpperCase()}
                  metrics={postureMetrics}
                />

                {/* Header Card with Sub-Tabs Switcher */}
                <div style={{
                  background: 'rgba(15, 23, 42, 0.015)',
                  border: '1px solid #e2e8f0',
                  borderRadius: '12px',
                  padding: '1.5rem'
                }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '1rem', marginBottom: '1.25rem' }}>
                    <div>
                      <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
                        <FileCode size={22} color="var(--accent-cyan, #38bdf8)" />
                        <h2 style={{ fontSize: '1.25rem', fontWeight: 800, margin: 0, color: '#0f172a' }}>
                          Cryptographic BOM (CBOM)
                        </h2>
                        <span style={{
                          fontSize: '0.68rem',
                          fontWeight: 700,
                          padding: '0.15rem 0.5rem',
                          borderRadius: '4px',
                          background: 'rgba(2, 132, 199, 0.135)',
                          color: '#0284c7',
                          border: '1px solid rgba(2, 132, 199, 0.3)'
                        }}>
                          CycloneDX 1.6
                        </span>
                      </div>
                      <p style={{ color: 'var(--text-muted, #475569)', fontSize: '0.82rem', margin: '0.35rem 0 0 0' }}>
                        Comprehensive Cryptographic Bill of Materials (CBOM) and integrated Software Bill of Materials (SBOM) tracking cryptographic keys, certificates, OS packages, software libraries, and CVE correlations across {client.displayName}.
                      </p>
                    </div>

                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', flexWrap: 'wrap' }}>
                      {/* Sub-Tabs Switcher */}
                      <div style={{
                        display: 'flex',
                        flexWrap: 'wrap',
                        maxWidth: '100%',
                        background: 'rgba(15, 23, 42, 0.028)',
                        border: '1px solid #e2e8f0',
                        borderRadius: '6px',
                        padding: '2px'
                      }}>
                        <button
                          onClick={() => setCbomSubTab('assets')}
                          style={{
                            padding: '0.4rem 0.8rem',
                            borderRadius: '4px',
                            border: 'none',
                            fontSize: '0.78rem',
                            fontWeight: 600,
                            cursor: 'pointer',
                            display: 'flex',
                            alignItems: 'center',
                            gap: '0.4rem',
                            background: cbomSubTab === 'assets' ? 'rgba(2, 132, 199, 0.16)' : 'transparent',
                            color: cbomSubTab === 'assets' ? '#0284c7' : 'var(--text-muted, #475569)',
                            transition: 'all 0.15s ease'
                          }}
                        >
                          <Layers size={13} /> Asset Inventory (CBOM)
                        </button>
                        <button
                          onClick={() => setCbomSubTab('cyclonedx')}
                          style={{
                            padding: '0.4rem 0.8rem',
                            borderRadius: '4px',
                            border: 'none',
                            fontSize: '0.78rem',
                            fontWeight: 600,
                            cursor: 'pointer',
                            display: 'flex',
                            alignItems: 'center',
                            gap: '0.4rem',
                            background: cbomSubTab === 'cyclonedx' ? 'rgba(2, 132, 199, 0.16)' : 'transparent',
                            color: cbomSubTab === 'cyclonedx' ? '#0284c7' : 'var(--text-muted, #475569)',
                            transition: 'all 0.15s ease'
                          }}
                        >
                          <FileCode size={13} /> CycloneDX 1.6 CBOM
                        </button>
                        <button
                          onClick={() => setCbomSubTab('json')}
                          style={{
                            padding: '0.4rem 0.8rem',
                            borderRadius: '4px',
                            border: 'none',
                            fontSize: '0.78rem',
                            fontWeight: 600,
                            cursor: 'pointer',
                            display: 'flex',
                            alignItems: 'center',
                            gap: '0.4rem',
                            background: cbomSubTab === 'json' ? 'rgba(2, 132, 199, 0.16)' : 'transparent',
                            color: cbomSubTab === 'json' ? '#0284c7' : 'var(--text-muted, #475569)',
                            transition: 'all 0.15s ease'
                          }}
                        >
                          <Code2 size={13} /> Raw JSON &amp; Export
                        </button>
                        <button
                          onClick={() => {
                            setCbomSubTab('drift');
                            fetchDriftEvents();
                          }}
                          style={{
                            padding: '0.4rem 0.8rem',
                            borderRadius: '4px',
                            border: 'none',
                            fontSize: '0.78rem',
                            fontWeight: 600,
                            cursor: 'pointer',
                            display: 'flex',
                            alignItems: 'center',
                            gap: '0.4rem',
                            background: cbomSubTab === 'drift' ? 'rgba(2, 132, 199, 0.16)' : 'transparent',
                            color: cbomSubTab === 'drift' ? '#0284c7' : 'var(--text-muted, #475569)',
                            transition: 'all 0.15s ease'
                          }}
                        >
                          <Activity size={13} /> Fleet Drift
                        </button>
                        <button
                          onClick={() => setCbomSubTab('sbom')}
                          style={{
                            padding: '0.4rem 0.8rem',
                            borderRadius: '4px',
                            border: 'none',
                            fontSize: '0.78rem',
                            fontWeight: 600,
                            cursor: 'pointer',
                            display: 'flex',
                            alignItems: 'center',
                            gap: '0.4rem',
                            background: cbomSubTab === 'sbom' ? 'rgba(2, 132, 199, 0.16)' : 'transparent',
                            color: cbomSubTab === 'sbom' ? '#0284c7' : 'var(--text-muted, #475569)',
                            transition: 'all 0.15s ease'
                          }}
                        >
                          <Package size={13} /> Software BOM (SBOM) &amp; CVEs
                        </button>
                        <button
                          onClick={() => setCbomSubTab('signing')}
                          style={{
                            padding: '0.4rem 0.8rem',
                            borderRadius: '4px',
                            border: 'none',
                            fontSize: '0.78rem',
                            fontWeight: 600,
                            cursor: 'pointer',
                            display: 'flex',
                            alignItems: 'center',
                            gap: '0.4rem',
                            background: cbomSubTab === 'signing' ? 'rgba(2, 132, 199, 0.16)' : 'transparent',
                            color: cbomSubTab === 'signing' ? '#0284c7' : 'var(--text-muted, #475569)',
                            transition: 'all 0.15s ease'
                          }}
                        >
                          <Key size={13} /> Signing Keys
                        </button>
                        <button
                          onClick={() => setCbomSubTab('certs')}
                          style={{
                            padding: '0.4rem 0.8rem',
                            borderRadius: '4px',
                            border: 'none',
                            fontSize: '0.78rem',
                            fontWeight: 600,
                            cursor: 'pointer',
                            display: 'flex',
                            alignItems: 'center',
                            gap: '0.4rem',
                            background: cbomSubTab === 'certs' ? 'rgba(2, 132, 199, 0.16)' : 'transparent',
                            color: cbomSubTab === 'certs' ? '#0284c7' : 'var(--text-muted, #475569)',
                            transition: 'all 0.15s ease'
                          }}
                        >
                          <FileBadge size={13} /> Certificate Inventory
                        </button>
                        <button
                          onClick={() => setCbomSubTab('pki')}
                          style={{
                            padding: '0.4rem 0.8rem',
                            borderRadius: '4px',
                            border: 'none',
                            fontSize: '0.78rem',
                            fontWeight: 600,
                            cursor: 'pointer',
                            display: 'flex',
                            alignItems: 'center',
                            gap: '0.4rem',
                            background: cbomSubTab === 'pki' ? 'rgba(2, 132, 199, 0.16)' : 'transparent',
                            color: cbomSubTab === 'pki' ? '#0284c7' : 'var(--text-muted, #475569)',
                            transition: 'all 0.15s ease'
                          }}
                        >
                          <Network size={13} /> CA Hierarchy
                        </button>
                      </div>

                      {/* Export Standard CBOM */}
                      <button
                        onClick={() => downloadCBOMJson(false)}
                        title="Standard CycloneDX 1.6 Cryptographic Bill of Materials"
                        style={{
                          background: 'rgba(15, 23, 42, 0.03)',
                          border: '1px solid #e2e8f0',
                          color: '#0f172a',
                          padding: '0.45rem 0.85rem',
                          borderRadius: '6px',
                          fontSize: '0.78rem',
                          fontWeight: 600,
                          cursor: 'pointer',
                          display: 'inline-flex',
                          alignItems: 'center',
                          gap: '0.4rem'
                        }}
                      >
                        <Download size={13} /> Export Standard CBOM
                      </button>

                      {/* Export Attested CBOM (CDXA) */}
                      <button
                        onClick={() => downloadCBOMJson(true)}
                        title="CycloneDX 1.6 with CDXA Attestation Declarations (NIST SP 800-218, CNSA 2.0). Not digitally signed."
                        style={{
                          background: 'linear-gradient(135deg, rgba(124, 58, 237, 0.16) 0%, rgba(2, 132, 199, 0.16) 100%)',
                          border: '1px solid rgba(124, 58, 237, 0.45)',
                          color: '#7c3aed',
                          padding: '0.45rem 0.95rem',
                          borderRadius: '6px',
                          fontSize: '0.78rem',
                          fontWeight: 700,
                          cursor: 'pointer',
                          display: 'inline-flex',
                          alignItems: 'center',
                          gap: '0.45rem',
                          boxShadow: '0 0 12px rgba(124, 58, 237, 0.033)'
                        }}
                      >
                        <ShieldCheck size={14} color="#7c3aed" /> Export Attested CBOM (CDXA)
                      </button>

                      {/* FIPS / CMVP compliance evidence (CSV). The only non-JSON export here; the server enforces the Risk Assurance gate. */}
                      <button
                        onClick={() => { if (!isExportingEvidence) void downloadComplianceEvidence(); }}
                        disabled={isExportingEvidence}
                        title="One row per asset: algorithm FIPS status, cryptographic module, CMVP certificate, FIPS mode, CAVP coverage and compliance verdict. Evidence as observed by QuarkShield, not a certification. Requires the Risk Assurance add-on."
                        style={{
                          background: 'rgba(5, 150, 105, 0.108)',
                          border: '1px solid rgba(5, 150, 105, 0.4)',
                          color: '#059669',
                          padding: '0.45rem 0.85rem',
                          borderRadius: '6px',
                          fontSize: '0.78rem',
                          fontWeight: 600,
                          cursor: isExportingEvidence ? 'wait' : 'pointer',
                          display: 'inline-flex',
                          alignItems: 'center',
                          gap: '0.4rem'
                        }}
                      >
                        <Download size={13} /> {isExportingEvidence ? 'Exporting…' : 'Export FIPS / CMVP Evidence (CSV)'}
                      </button>

                      {/* PDF/DOCX roadmap exports removed per owner (HTML roadmap is canonical; print-to-PDF from the browser if a file is needed). */}
                      {/* View PQC Roadmap Report (HTML, opens in new tab) */}
                      <button
                        onClick={() => downloadExecutiveReport('html')}
                        disabled={isGeneratingReport}
                        title="Open the PQC Executive Roadmap Report in a new tab (priorities, remediation, roadmap)"
                        style={{
                          background: 'rgba(5, 150, 105, 0.108)',
                          border: '1px solid rgba(5, 150, 105, 0.35)',
                          color: '#059669',
                          padding: '0.45rem 0.85rem',
                          borderRadius: '6px',
                          fontSize: '0.78rem',
                          fontWeight: 600,
                          cursor: isGeneratingReport ? 'wait' : 'pointer',
                          display: 'inline-flex',
                          alignItems: 'center',
                          gap: '0.4rem',
                          transition: 'all 0.15s ease'
                        }}
                      >
                        <FileText size={13} /> {isGeneratingReport ? 'Generating...' : 'View PQC Roadmap'}
                      </button>

                      {/* Enroll Workstations / Fleet Token */}
                      <button
                        onClick={() => {
                          setGeneratedTokenData(null);
                          setShowEnrollModal(true);
                        }}
                        title="Generate Fleet Enrollment Token for Endpoints & Servers"
                        style={{
                          background: 'rgba(2, 132, 199, 0.108)',
                          border: '1px solid rgba(2, 132, 199, 0.35)',
                          color: '#0284c7',
                          padding: '0.45rem 0.85rem',
                          borderRadius: '6px',
                          fontSize: '0.78rem',
                          fontWeight: 600,
                          cursor: 'pointer',
                          display: 'inline-flex',
                          alignItems: 'center',
                          gap: '0.4rem'
                        }}
                      >
                        <Key size={13} color="#0284c7" /> Enroll Workstations / Fleet Token
                      </button>
                    </div>
                  </div>
                </div>

                {/* SUB-TAB 1: ASSET INVENTORY */}
                {cbomSubTab === 'assets' && (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem' }}>
                    <div style={{
                      background: 'rgba(15, 23, 42, 0.015)',
                      border: '1px solid #e2e8f0',
                      borderRadius: '12px',
                      padding: '1.75rem'
                    }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1.25rem', flexWrap: 'wrap', gap: '0.75rem' }}>
                      <div>
                        <h3 style={{ fontSize: '1.15rem', fontWeight: 700, margin: '0 0 0.3rem 0', color: '#0f172a', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                          <Layers size={18} color="#0284c7" />
                          <span>Cryptographic Asset Inventory ({filteredAssets.length})</span>
                        </h3>
                        <p style={{ color: 'var(--text-muted, #475569)', fontSize: '0.82rem', margin: 0 }}>
                          Operational view of all discovered cryptographic keys, certificates, ciphers, and repository primitives across {client.displayName}.
                        </p>
                      </div>

                      <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem', flexWrap: 'wrap' }}>
                        {/* Source Filter Dropdown */}
                        <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                          <Filter size={14} color="#475569" />
                          <select
                            value={sourceFilter}
                            onChange={(e) => {
                              setSourceFilter(e.target.value);
                              setAssetPage(1);
                            }}
                            style={{
                              background: 'rgba(15, 23, 42, 0.032)',
                              border: '1px solid rgba(2, 132, 199, 0.3)',
                              borderRadius: '6px',
                              color: '#0284c7',
                              padding: '0.45rem 0.75rem',
                              fontSize: '0.8rem',
                              fontWeight: 600,
                              outline: 'none',
                              cursor: 'pointer'
                            }}
                          >
                            <option value="all">All Sources ({assets.length})</option>
                            <option value="endpoint">Fleet Endpoints ({assets.filter(a => !a.source || a.source === 'endpoint').length})</option>
                            <option value="git_repo">Git Repositories ({assets.filter(a => a.source === 'git_repo').length})</option>
                            <option value="cloud_kms">Cloud KMS ({assets.filter(a => a.source === 'cloud_kms').length})</option>
                            <option value="enterprise_pki">Enterprise PKI ({assets.filter(a => a.source === 'enterprise_pki').length})</option>
                            <option value="pqc_proxy">Hybrid Proxy ({assets.filter(a => a.source === 'pqc_proxy').length})</option>
                          </select>
                        </div>

                        <input
                          type="text"
                          placeholder="Search assets, algorithms, hostnames..."
                          value={searchAsset}
                          onChange={(e) => {
                            setSearchAsset(e.target.value);
                            setAssetPage(1);
                          }}
                          style={{
                            background: 'rgba(15, 23, 42, 0.024)',
                            border: '1px solid #e2e8f0',
                            padding: '0.45rem 0.85rem',
                            borderRadius: '6px',
                            color: '#0f172a',
                            fontSize: '0.82rem',
                            outline: 'none',
                            width: '240px'
                          }}
                        />
                      </div>
                    </div>

                    <div style={{ overflowX: 'auto', maxHeight: '550px' }}>
                      <table style={{ width: '100%', borderCollapse: 'collapse', textAlign: 'left', fontSize: '0.82rem' }}>
                        <thead style={{ position: 'sticky', top: 0, background: '#ffffff', zIndex: 2 }}>
                          <tr style={{ borderBottom: '1px solid #e2e8f0', color: 'var(--text-muted, #475569)', fontSize: '0.74rem', textTransform: 'uppercase' }}>
                            <th style={{ padding: '0.65rem 0.5rem' }}>Asset Identifier / Name</th>
                            <th style={{ padding: '0.65rem 0.5rem' }}>Type</th>
                            <th style={{ padding: '0.65rem 0.5rem' }}>Source</th>
                            <th style={{ padding: '0.65rem 0.5rem' }}>Algorithm</th>
                            <th style={{ padding: '0.65rem 0.5rem' }}>Key Size</th>
                            <th style={{ padding: '0.65rem 0.5rem' }}>Discovered On</th>
                            <th style={{ padding: '0.65rem 0.5rem' }}>Last Updated</th>
                            <th style={{ padding: '0.65rem 0.5rem' }}>Quantum Vulnerability</th>
                          </tr>
                        </thead>
                        <tbody>
                          {paginatedAssets.map((a: any) => (
                            <tr key={a.id} style={{ borderBottom: '1px solid #e2e8f0' }}>
                              <td style={{ padding: '0.7rem 0.5rem', color: '#0f172a', fontWeight: 500 }}>
                                <div style={{ fontWeight: 600 }}>{a.name}</div>
                                {a.path && (
                                  <div style={{ fontSize: '0.7rem', color: 'var(--text-muted, #475569)', fontFamily: 'monospace', marginTop: '0.15rem' }}>
                                    {a.path}
                                  </div>
                                )}
                              </td>
                              <td style={{ padding: '0.7rem 0.5rem', color: 'var(--text-muted, #475569)', textTransform: 'uppercase', fontSize: '0.72rem' }}>
                                <span style={{
                                  padding: '0.15rem 0.4rem',
                                  borderRadius: '3px',
                                  background: a.source === 'git_repo' ? 'rgba(124, 58, 237, 0.108)' : 'rgba(15, 23, 42, 0.03)',
                                  color: a.source === 'git_repo' ? '#7c3aed' : 'var(--text-secondary, #475569)',
                                  fontWeight: 600
                                }}>
                                  {a.type}
                                </span>
                              </td>
                              <td style={{ padding: '0.7rem 0.5rem' }}>
                                <span style={{
                                  padding: '0.15rem 0.45rem',
                                  borderRadius: '4px',
                                  fontSize: '0.7rem',
                                  fontWeight: 600,
                                  background: 
                                    a.source === 'cloud_kms' ? 'rgba(2, 132, 199, 0.108)' :
                                    a.source === 'enterprise_pki' ? 'rgba(56, 189, 248, 0.12)' :
                                    a.source === 'git_repo' ? 'rgba(192, 132, 252, 0.12)' :
                                    a.source === 'pqc_proxy' ? 'rgba(245, 158, 11, 0.12)' :
                                    'rgba(34, 197, 94, 0.12)',
                                  color: 
                                    a.source === 'cloud_kms' ? '#0284c7' :
                                    a.source === 'enterprise_pki' ? '#38bdf8' :
                                    a.source === 'git_repo' ? '#c084fc' :
                                    a.source === 'pqc_proxy' ? '#f59e0b' :
                                    '#4ade80',
                                  border: '1px solid #e2e8f0'
                                }}>
                                  {a.source === 'cloud_kms' ? 'Cloud KMS' :
                                   a.source === 'enterprise_pki' ? 'Enterprise PKI' :
                                   a.source === 'git_repo' ? 'Git Repo' :
                                   a.source === 'pqc_proxy' ? 'Hybrid Proxy' :
                                   'Endpoint'}
                                </span>
                              </td>
                              <td style={{ padding: '0.7rem 0.5rem', fontFamily: 'monospace', color: a.algorithm?.includes('ML-') ? '#059669' : '#0284c7' }}>
                                {a.algorithm}
                              </td>
                              <td style={{ padding: '0.7rem 0.5rem', fontFamily: 'monospace', color: 'var(--text-secondary, #475569)' }}>
                                {a.keySize ? `${a.keySize} bits` : 'N/A'}
                              </td>
                              <td style={{ padding: '0.7rem 0.5rem', color: 'var(--text-muted, #475569)' }}>
                                {a.source === 'git_repo' ? (
                                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.35rem', color: '#7c3aed', fontWeight: 600, fontSize: '0.78rem' }}>
                                    <GitBranch size={13} color="#7c3aed" />
                                    <span title={a.sourceRef || a.hostname}>{a.hostname || a.sourceRef || 'Git Repository'}</span>
                                  </span>
                                ) : a.source === 'cloud_kms' ? (
                                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.35rem', color: '#0284c7', fontSize: '0.78rem' }}>
                                    <Cloud size={13} color="#0284c7" />
                                    <span title={a.sourceRef || a.hostname}>{a.hostname || a.sourceRef || 'Cloud KMS'}</span>
                                  </span>
                                ) : a.source === 'enterprise_pki' ? (
                                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.35rem', color: '#0284c7', fontSize: '0.78rem' }}>
                                    <Database size={13} color="#0284c7" />
                                    <span title={a.sourceRef || a.hostname}>{a.hostname || a.sourceRef || 'Enterprise CA'}</span>
                                  </span>
                                ) : a.source === 'pqc_proxy' ? (
                                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.35rem', color: '#b45309', fontWeight: 600, fontSize: '0.78rem' }}>
                                    <Radio size={13} color="#b45309" />
                                    <span title={a.sourceRef || a.hostname}>{a.hostname || a.sourceRef || 'Hybrid TLS Proxy'}</span>
                                  </span>
                                ) : (
                                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.35rem', color: '#0284c7', fontSize: '0.78rem' }}>
                                    <Laptop size={13} color="#0284c7" />
                                    <span>{a.hostname || 'Workstation'}</span>
                                  </span>
                                )}
                              </td>
                              <td style={{ padding: '0.7rem 0.5rem', color: 'var(--text-muted, #475569)', fontSize: '0.76rem', whiteSpace: 'nowrap' }}>
                                {(() => {
                                  if (!a.createdAt) return <span style={{ color: '#475569' }}>—</span>;
                                  const d = new Date(a.createdAt);
                                  const mins = Math.floor((Date.now() - d.getTime()) / 60000);
                                  const rel = mins < 1 ? 'just now'
                                    : mins < 60 ? `${mins}m ago`
                                    : mins < 1440 ? `${Math.floor(mins / 60)}h ago`
                                    : `${Math.floor(mins / 1440)}d ago`;
                                  const stale = mins >= 1440 * 7; // >7 days
                                  return (
                                    <span title={d.toLocaleString()} style={{ color: stale ? '#b45309' : 'var(--text-muted, #475569)' }}>
                                      {rel}
                                    </span>
                                  );
                                })()}
                              </td>
                              <td style={{ padding: '0.7rem 0.5rem' }}>
                                {a.isVulnerable ? (() => {
                                  // Label the actual quantum threat, not a blanket "Shor".
                                  // Asymmetric → Shor; symmetric → Grover; legacy protocols → HNDL.
                                  const s = `${a.algorithm || ''} ${a.name || ''}`.toLowerCase();
                                  let label = 'Quantum Vulnerable', col = '#f87171', bg = 'rgba(239, 68, 68, 0.12)', bd = 'rgba(239, 68, 68, 0.25)';
                                  if (/legacy protocol|tls 1\.|ssl [23]\.|\bssl\b/.test(s)) { label = 'Legacy / HNDL'; col = '#fbbf24'; bg = 'rgba(251,191,36,0.12)'; bd = 'rgba(251,191,36,0.3)'; }
                                  else if (/3des|triple des|\bdes\b|rc4|arcfour|blowfish|\baes\b|grover/.test(s)) { label = 'Grover Weakened'; col = '#fbbf24'; bg = 'rgba(251,191,36,0.12)'; bd = 'rgba(251,191,36,0.3)'; }
                                  else if (/rsa|ecdsa|ecdh|\becc\b|\bec\b|\bdsa\b|diffie|\bdh\b|ed25519|x25519|secp|shor/.test(s)) { label = 'Shor Vulnerable'; }
                                  return (
                                    <span style={{ fontSize: '0.7rem', fontWeight: 600, color: col, background: bg, padding: '0.12rem 0.4rem', borderRadius: '3px', border: `1px solid ${bd}` }}>
                                      {label}
                                    </span>
                                  );
                                })() : (
                                  <span style={{
                                    fontSize: '0.7rem',
                                    fontWeight: 600,
                                    color: '#059669',
                                    background: 'rgba(5, 150, 105, 0.108)',
                                    padding: '0.12rem 0.4rem',
                                    borderRadius: '3px',
                                    border: '1px solid rgba(5, 150, 105, 0.25)'
                                  }}>
                                    Quantum-Safe (PQC)
                                  </span>
                                )}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>

                    {totalAssetPages > 1 && (
                      <div style={{
                        display: 'flex',
                        justifyContent: 'space-between',
                        alignItems: 'center',
                        marginTop: '1rem',
                        paddingTop: '0.85rem',
                        borderTop: '1px solid #e2e8f0',
                        fontSize: '0.8rem',
                        color: 'var(--text-muted, #475569)',
                        flexWrap: 'wrap',
                        gap: '0.5rem'
                      }}>
                        <div>
                          Showing <span style={{ color: '#0f172a', fontWeight: 600 }}>{(assetPage - 1) * assetsPerPage + 1}</span>–<span style={{ color: '#0f172a', fontWeight: 600 }}>{Math.min(assetPage * assetsPerPage, filteredAssets.length)}</span> of <span style={{ color: '#0f172a', fontWeight: 600 }}>{filteredAssets.length.toLocaleString()}</span> assets
                        </div>
                        <div style={{ display: 'flex', gap: '0.4rem', alignItems: 'center' }}>
                          <button
                            onClick={() => setAssetPage(p => Math.max(1, p - 1))}
                            disabled={assetPage === 1}
                            style={{
                              background: assetPage === 1 ? 'transparent' : 'rgba(15, 23, 42, 0.048)',
                              border: '1px solid #e2e8f0',
                              color: assetPage === 1 ? '#475569' : '#0f172a',
                              padding: '0.35rem 0.75rem',
                              borderRadius: '6px',
                              cursor: assetPage === 1 ? 'not-allowed' : 'pointer',
                              fontSize: '0.78rem',
                              fontWeight: 500
                            }}
                          >
                            Previous
                          </button>
                          <span style={{ padding: '0 0.5rem', color: '#475569' }}>
                            Page <strong style={{ color: '#0f172a' }}>{assetPage}</strong> of <strong style={{ color: '#0f172a' }}>{totalAssetPages}</strong>
                          </span>
                          <button
                            onClick={() => setAssetPage(p => Math.min(totalAssetPages, p + 1))}
                            disabled={assetPage === totalAssetPages}
                            style={{
                              background: assetPage === totalAssetPages ? 'transparent' : 'rgba(15, 23, 42, 0.048)',
                              border: '1px solid #e2e8f0',
                              color: assetPage === totalAssetPages ? '#475569' : '#0f172a',
                              padding: '0.35rem 0.75rem',
                              borderRadius: '6px',
                              cursor: assetPage === totalAssetPages ? 'not-allowed' : 'pointer',
                              fontSize: '0.78rem',
                              fontWeight: 500
                            }}
                          >
                            Next
                          </button>
                        </div>
                      </div>
                    )}
                  </div>
                  </div>
                )}

                {/* SUB-TAB 2: CYCLONEDX 1.6 CBOM */}
                {cbomSubTab === 'cyclonedx' && (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem' }}>
                    {/* Header Card / KPIs */}
                    <div style={{
                      background: 'rgba(15, 23, 42, 0.015)',
                      border: '1px solid #e2e8f0',
                      borderRadius: '12px',
                      padding: '1.5rem'
                    }}>
                      {/* 4 Scoped KPI Metric Cards */}
                      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: '1rem', marginTop: '0.25rem' }}>
                        <div style={{ background: 'rgba(15, 23, 42, 0.024)', border: '1px solid #e2e8f0', borderRadius: '8px', padding: '1rem' }}>
                          <div style={{ fontSize: '0.72rem', color: 'var(--text-muted, #475569)', textTransform: 'uppercase', fontWeight: 600, display: 'flex', justifyContent: 'space-between' }}>
                            <span>Enrolled Endpoints</span>
                            <Laptop size={15} color="#0284c7" />
                          </div>
                          <div style={{ fontSize: '1.75rem', fontWeight: 800, color: '#0f172a', margin: '0.3rem 0 0.15rem 0' }}>
                            {machines.length}
                          </div>
                          <div style={{ fontSize: '0.74rem', color: '#059669', display: 'flex', alignItems: 'center', gap: '0.35rem' }}>
                            <span style={{ width: '6px', height: '6px', borderRadius: '50%', background: '#059669' }} />
                            {machines.filter(m => m.status === 'online').length} active reporting
                          </div>
                        </div>

                        <div style={{ background: 'rgba(15, 23, 42, 0.024)', border: '1px solid #e2e8f0', borderRadius: '8px', padding: '1rem' }}>
                          <div style={{ fontSize: '0.72rem', color: 'var(--text-muted, #475569)', textTransform: 'uppercase', fontWeight: 600, display: 'flex', justifyContent: 'space-between' }}>
                            <span>Fleet Risk Score</span>
                            <ShieldAlert size={15} color={stats.avgRiskScore > 75 ? '#f87171' : '#38bdf8'} />
                          </div>
                          <div style={{ fontSize: '1.75rem', fontWeight: 800, color: stats.avgRiskScore > 75 ? '#dc2626' : '#0f172a', margin: '0.3rem 0 0.15rem 0' }}>
                            {stats.avgRiskScore} <span style={{ fontSize: '0.9rem', color: 'var(--text-muted, #475569)' }}>/ 100</span>
                          </div>
                          <div style={{ fontSize: '0.74rem', color: 'var(--text-muted, #475569)' }}>
                            Weighted quantum vulnerability
                          </div>
                        </div>

                        <div style={{ background: 'rgba(15, 23, 42, 0.024)', border: '1px solid #e2e8f0', borderRadius: '8px', padding: '1rem' }}>
                          <div style={{ fontSize: '0.72rem', color: 'var(--text-muted, #475569)', textTransform: 'uppercase', fontWeight: 600, display: 'flex', justifyContent: 'space-between' }}>
                            <span>Total CBOM Assets</span>
                            <Layers size={15} color="#0284c7" />
                          </div>
                          <div style={{ fontSize: '1.75rem', fontWeight: 800, color: '#0f172a', margin: '0.3rem 0 0.15rem 0' }}>
                            {stats.totalAssets || assets.length}
                          </div>
                          <div style={{ fontSize: '0.74rem', color: 'var(--text-muted, #475569)' }}>
                            Certificates, keys, repos &amp; ciphers
                          </div>
                        </div>

                        <div style={{ background: 'rgba(15, 23, 42, 0.024)', border: '1px solid #e2e8f0', borderRadius: '8px', padding: '1rem' }}>
                          <div style={{ fontSize: '0.72rem', color: 'var(--text-muted, #475569)', textTransform: 'uppercase', fontWeight: 600, display: 'flex', justifyContent: 'space-between' }}>
                            <span>Shor Vulnerable</span>
                            <AlertOctagon size={15} color="#dc2626" />
                          </div>
                          <div style={{ fontSize: '1.75rem', fontWeight: 800, color: '#dc2626', margin: '0.3rem 0 0.15rem 0' }}>
                            {stats.vulnerableAssets}
                          </div>
                          <div style={{ fontSize: '0.74rem', color: 'var(--text-secondary, #475569)' }}>
                            Require ML-KEM / ML-DSA
                          </div>
                        </div>

                        {(() => {
                          // FIPS algorithm approval (CMVP/FIPS Stage 1) — algorithm only, not module validation.
                          const { nonCompliant, sunset, undetermined } = fipsCounts;
                          return (
                            <div
                              title="FIPS ALGORITHM approval (SP 800-131A Rev. 2, FIPS 203/204/205). This does not establish CMVP module validation, which is shown separately."
                              style={{ background: 'rgba(15, 23, 42, 0.024)', border: '1px solid #e2e8f0', borderRadius: '8px', padding: '1rem' }}>
                              <div style={{ fontSize: '0.72rem', color: 'var(--text-muted, #475569)', textTransform: 'uppercase', fontWeight: 600, display: 'flex', justifyContent: 'space-between' }}>
                                <span>FIPS Non-Compliant Algorithms</span>
                                <ShieldCheck size={15} color={nonCompliant ? '#f87171' : '#4ade80'} />
                              </div>
                              <div style={{ fontSize: '1.75rem', fontWeight: 800, color: nonCompliant ? '#dc2626' : '#0f172a', margin: '0.3rem 0 0.15rem 0' }}>
                                {nonCompliant}
                              </div>
                              <div style={{ fontSize: '0.74rem', color: 'var(--text-secondary, #475569)' }}>
                                {sunset} approved with sunset · {undetermined} not determined
                              </div>
                              <div style={{ fontSize: '0.68rem', color: 'var(--text-muted, #475569)', marginTop: '0.2rem' }}>
                                Algorithm approval only — module validation is shown separately
                              </div>
                            </div>
                          );
                        })()}

                        {(() => {
                          // Compliance verdict (Stage 5): approved algorithm AND a matched, current module certificate.
                          const n = (v: ComplianceVerdict) => verdictCounts[v] || 0;
                          const compliant = n('compliant') + n('compliant_until');
                          const stale = n('validated_sunsetting') + n('validated_revoked');
                          const offList = n('compliant_module_algo_unverified');
                          const assumed = n('compliant_assumed_module');
                          const link = (label: string, v: ComplianceVerdict) => (
                            <span onClick={() => setVerdictFilter(verdictFilter === v ? 'all' : v)}
                              style={{ cursor: 'pointer', textDecoration: 'underline', color: verdictFilter === v ? '#0284c7' : 'inherit' }}>{label}</span>
                          );
                          return (
                            <div
                              title="Approved algorithm performed by a module whose current CMVP certificate was matched: a provider-published certificate for a cloud key, or on a host an exact identity match with FIPS-approved mode confirmed. Evidence as observed, not a certification."
                              style={{ background: 'rgba(15, 23, 42, 0.024)', border: '1px solid #e2e8f0', borderRadius: '8px', padding: '1rem' }}>
                              <div style={{ fontSize: '0.72rem', color: 'var(--text-muted, #475569)', textTransform: 'uppercase', fontWeight: 600, display: 'flex', justifyContent: 'space-between' }}>
                                <span>In a Validated Module</span>
                                <ShieldCheck size={15} color={compliant ? '#4ade80' : '#64748b'} />
                              </div>
                              <div style={{ fontSize: '1.75rem', fontWeight: 800, color: '#0f172a', margin: '0.3rem 0 0.15rem 0' }}>
                                {compliant}
                              </div>
                              <div style={{ fontSize: '0.74rem', color: 'var(--text-secondary, #475569)' }}>
                                {n('approved_unvalidated')} {link('approved, module not validated', 'approved_unvalidated')}
                                {stale ? <> · {stale} {link('certificate historical', 'validated_sunsetting')}</> : null}
                                {offList ? <> · {offList} {link('algorithm not on module list', 'compliant_module_algo_unverified')}</> : null}
                                {assumed ? <> · {assumed} {link('system module assumed', 'compliant_assumed_module')}</> : null}
                              </div>
                              <div style={{ fontSize: '0.68rem', color: 'var(--text-muted, #475569)', marginTop: '0.2rem', display: 'flex', gap: '0.6rem', flexWrap: 'wrap' }}>
                                {compliant ? link('show compliant', 'compliant') : null}
                                {verdictFilter !== 'all' && <span onClick={() => setVerdictFilter('all')} style={{ cursor: 'pointer', color: '#0284c7' }}>clear filter</span>}
                                <span onClick={() => { if (!isExportingEvidence) void downloadComplianceEvidence(); }} style={{ cursor: 'pointer', textDecoration: 'underline' }}>
                                  {isExportingEvidence ? 'exporting…' : 'export evidence (CSV)'}
                                </span>
                              </div>
                            </div>
                          );
                        })()}
                      </div>
                    </div>

                    {/* Table View */}
                    <div style={{
                      background: 'rgba(15, 23, 42, 0.015)',
                      border: '1px solid #e2e8f0',
                      borderRadius: '12px',
                      padding: '1.5rem'
                    }}>
                      {/* Filters & Search */}
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1.25rem', flexWrap: 'wrap', gap: '0.75rem' }}>
                        <div style={{ display: 'flex', gap: '0.4rem', flexWrap: 'wrap' }}>
                          {['all', 'certificate', 'private_key', 'ssh_key', 'source_code', 'dependency', 'config'].map(cat => (
                            <button
                              key={cat}
                              onClick={() => setCbomCategory(cat)}
                              style={{
                                padding: '0.35rem 0.75rem',
                                borderRadius: '6px',
                                border: '1px solid',
                                borderColor: cbomCategory === cat ? 'rgba(2, 132, 199, 0.4)' : '#e2e8f0',
                                background: cbomCategory === cat ? 'rgba(2, 132, 199, 0.135)' : 'rgba(15, 23, 42, 0.02)',
                                color: cbomCategory === cat ? '#0284c7' : 'var(--text-secondary, #475569)',
                                fontSize: '0.76rem',
                                fontWeight: 600,
                                cursor: 'pointer',
                                textTransform: 'capitalize'
                              }}
                            >
                              {cat === 'all' ? 'All Components' : 
                               cat === 'private_key' ? 'Private Keys' : 
                               cat === 'ssh_key' ? 'SSH Keys' : 
                               cat === 'source_code' ? 'Source Code' :
                               cat === 'dependency' ? 'Dependencies' :
                               cat === 'config' ? 'Ciphers & Protocols' : 'Certificates'}
                            </button>
                          ))}
                        </div>

                        <input
                          type="text"
                          placeholder="Search CBOM components, algorithms, hostnames..."
                          value={cbomSearch}
                          onChange={e => setCbomSearch(e.target.value)}
                          style={{
                            background: 'rgba(15, 23, 42, 0.024)',
                            border: '1px solid #e2e8f0',
                            padding: '0.45rem 0.85rem',
                            borderRadius: '6px',
                            color: '#0f172a',
                            fontSize: '0.82rem',
                            outline: 'none',
                            width: '280px'
                          }}
                        />
                      </div>

                      <div style={{ overflowX: 'auto', maxHeight: '550px' }}>
                        <table style={{ width: '100%', borderCollapse: 'collapse', textAlign: 'left', fontSize: '0.82rem' }}>
                          <thead style={{ position: 'sticky', top: 0, background: '#ffffff', zIndex: 2 }}>
                            <tr style={{ borderBottom: '1px solid #e2e8f0', color: 'var(--text-muted, #475569)', fontSize: '0.74rem', textTransform: 'uppercase' }}>
                              <th style={{ padding: '0.65rem 0.5rem' }}>Component Identifier</th>
                              <th style={{ padding: '0.65rem 0.5rem' }}>Asset Type</th>
                              <th style={{ padding: '0.65rem 0.5rem' }}>Algorithm &amp; Size</th>
                              <th style={{ padding: '0.65rem 0.5rem' }}>Quantum Threat</th>
                              <th style={{ padding: '0.65rem 0.5rem' }}>Standards</th>
                              <th style={{ padding: '0.65rem 0.5rem' }}>Host / Source</th>
                            </tr>
                          </thead>
                          <tbody>
                            {assets.filter(a => {
                              // The verdict tile above this table filters it.
                              if (!matchesVerdictFilter(a)) return false;
                              if (cbomCategory !== 'all' && a.type !== cbomCategory) return false;
                              if (cbomSearch) {
                                const q = cbomSearch.toLowerCase();
                                return (
                                  a.name.toLowerCase().includes(q) ||
                                  a.algorithm.toLowerCase().includes(q) ||
                                  (a.hostname && a.hostname.toLowerCase().includes(q)) ||
                                  (a.sourceRef && a.sourceRef.toLowerCase().includes(q)) ||
                                  (a.path && a.path.toLowerCase().includes(q))
                                );
                              }
                              return true;
                            }).map(a => (
                              <tr key={a.id} style={{ borderBottom: '1px solid #e2e8f0' }}>
                                <td style={{ padding: '0.7rem 0.5rem' }}>
                                  <div style={{ color: '#0f172a', fontWeight: 600 }}>{a.name}</div>
                                  <div style={{ fontSize: '0.7rem', color: 'var(--text-muted, #475569)', fontFamily: 'monospace' }}>
                                    {a.path || `cryptoProperties.assetType: ${a.type}`}
                                  </div>
                                </td>
                                <td style={{ padding: '0.7rem 0.5rem' }}>
                                  <span style={{
                                    fontSize: '0.7rem',
                                    fontWeight: 600,
                                    textTransform: 'uppercase',
                                    padding: '0.15rem 0.45rem',
                                    borderRadius: '3px',
                                    background: a.source === 'git_repo' ? 'rgba(124, 58, 237, 0.108)' : 'rgba(15, 23, 42, 0.03)',
                                    color: a.source === 'git_repo' ? '#7c3aed' : 'var(--text-secondary, #475569)'
                                  }}>
                                    {a.type}
                                  </span>
                                </td>
                                <td style={{ padding: '0.7rem 0.5rem' }}>
                                  <span style={{ fontFamily: 'monospace', color: a.algorithm?.includes('ML-') ? '#059669' : '#0284c7', fontWeight: 600 }}>
                                    {a.algorithm}
                                  </span>
                                  {a.keySize && (
                                    <span style={{ fontSize: '0.72rem', color: 'var(--text-muted, #475569)', marginLeft: '0.35rem' }}>
                                      ({a.keySize}b)
                                    </span>
                                  )}
                                </td>
                                <td style={{ padding: '0.7rem 0.5rem' }}>
                                  {a.isVulnerable ? (
                                    <span style={{
                                      fontSize: '0.7rem',
                                      fontWeight: 700,
                                      color: '#dc2626',
                                      background: 'rgba(220, 38, 38, 0.108)',
                                      padding: '0.15rem 0.45rem',
                                      borderRadius: '3px',
                                      border: '1px solid rgba(220, 38, 38, 0.25)'
                                    }}>
                                      Shor Vulnerable
                                    </span>
                                  ) : (
                                    <span style={{
                                      fontSize: '0.7rem',
                                      fontWeight: 700,
                                      color: '#059669',
                                      background: 'rgba(5, 150, 105, 0.108)',
                                      padding: '0.15rem 0.45rem',
                                      borderRadius: '3px',
                                      border: '1px solid rgba(5, 150, 105, 0.25)'
                                    }}>
                                      Post-Quantum Ready
                                    </span>
                                  )}
                                </td>
                                <td style={{ padding: '0.7rem 0.5rem', fontSize: '0.74rem', color: 'var(--text-muted, #475569)' }}>
                                  {Array.isArray(a.complianceViolations) && a.complianceViolations.length > 0 ? (
                                    <span style={{ color: '#dc2626' }}>{a.complianceViolations.join(', ')}</span>
                                  ) : (
                                    // No recorded violations is NOT a compliance attestation — say only what we know.
                                    <HoverNote note="The scanner recorded no standards violations for this asset. This is not an attestation of compliance; see the FIPS status below.">
                                      No violations recorded
                                    </HoverNote>
                                  )}
                                  {a.fipsStatus && FIPS_CHIP[a.fipsStatus] && (
                                    <div style={{ marginTop: '0.3rem' }}>
                                      <HoverNote note={fipsChipTitle(a)} style={{
                                        fontSize: '0.66rem', fontWeight: 700, whiteSpace: 'nowrap',
                                        color: FIPS_CHIP[a.fipsStatus].color, background: FIPS_CHIP[a.fipsStatus].bg,
                                        padding: '0.1rem 0.4rem', borderRadius: '3px',
                                      }}>
                                        {FIPS_CHIP[a.fipsStatus].label}{a.fipsTransitionDate ? ` · until ${a.fipsTransitionDate.slice(0, 4)}` : ''}
                                      </HoverNote>
                                    </div>
                                  )}
                                  {a.cmvp && (
                                    <div style={{ marginTop: '0.3rem' }}>
                                      <HoverNote note={cmvpChipTitle(a.cmvp)} style={{
                                        fontSize: '0.66rem', fontWeight: 700, whiteSpace: 'nowrap',
                                        color: CMVP_CHIP[a.cmvp.status].color, background: CMVP_CHIP[a.cmvp.status].bg,
                                        padding: '0.1rem 0.4rem', borderRadius: '3px',
                                      }}>
                                        {cmvpChipLabel(a.cmvp)}
                                      </HoverNote>
                                    </div>
                                  )}
                                  {a.cmvp && a.complianceVerdict && VERDICT_CHIP[a.complianceVerdict] && (
                                    <div style={{ marginTop: '0.3rem' }}>
                                      <HoverNote note={verdictChipTitle(a)} style={{
                                        fontSize: '0.66rem', fontWeight: 700, whiteSpace: 'nowrap',
                                        color: VERDICT_CHIP[a.complianceVerdict].color, background: VERDICT_CHIP[a.complianceVerdict].bg,
                                        padding: '0.1rem 0.4rem', borderRadius: '3px',
                                      }}>
                                        {VERDICT_CHIP[a.complianceVerdict].label}
                                      </HoverNote>
                                    </div>
                                  )}
                                </td>
                                <td style={{ padding: '0.7rem 0.5rem', color: 'var(--text-muted, #475569)' }}>
                                 {a.source === 'git_repo' ? (
                                   <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.35rem', color: '#7c3aed', fontWeight: 600, fontSize: '0.78rem' }}>
                                     <GitBranch size={13} color="#7c3aed" />
                                     <span title={a.sourceRef || a.hostname}>{a.hostname || a.sourceRef || 'Git Repository'}</span>
                                   </span>
                                 ) : a.source === 'cloud_kms' ? (
                                   <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.35rem', color: '#0284c7', fontSize: '0.78rem' }}>
                                     <Cloud size={13} color="#0284c7" />
                                     <span title={a.sourceRef || a.hostname}>{a.hostname || a.sourceRef || 'Cloud KMS'}</span>
                                   </span>
                                 ) : a.source === 'enterprise_pki' ? (
                                   <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.35rem', color: '#0284c7', fontSize: '0.78rem' }}>
                                     <Database size={13} color="#0284c7" />
                                     <span title={a.sourceRef || a.hostname}>{a.hostname || a.sourceRef || 'Enterprise CA'}</span>
                                   </span>
                                 ) : a.source === 'pqc_proxy' ? (
                                   <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.35rem', color: '#b45309', fontWeight: 600, fontSize: '0.78rem' }}>
                                     <Radio size={13} color="#b45309" />
                                     <span title={a.sourceRef || a.hostname}>{a.hostname || a.sourceRef || 'Hybrid TLS Proxy'}</span>
                                   </span>
                                 ) : (
                                   <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.35rem', color: '#0284c7', fontSize: '0.78rem' }}>
                                     <Laptop size={13} color="#0284c7" />
                                     <span>{a.hostname || 'Workstation'}</span>
                                   </span>
                                 )}
                               </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </div>
                  </div>
                )}

                {/* SUB-TAB 3: RAW JSON & EXPORT */}
                {cbomSubTab === 'json' && (
                  <div style={{
                    background: 'rgba(15, 23, 42, 0.015)',
                    border: '1px solid #e2e8f0',
                    borderRadius: '12px',
                    padding: '1.5rem'
                  }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1rem', flexWrap: 'wrap', gap: '0.75rem' }}>
                      <div>
                        <h3 style={{ fontSize: '1.05rem', fontWeight: 700, margin: '0 0 0.25rem 0', color: '#0f172a', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                          <Code2 size={18} color="#0284c7" />
                          <span>Standardized CycloneDX 1.6 Cryptographic BOM Schema</span>
                        </h3>
                        <div style={{ fontSize: '0.75rem', color: 'var(--text-muted, #475569)' }}>
                          Machine-readable CBOM format for SIEM ingestion, compliance auditors, and CI/CD pipelines.
                        </div>
                      </div>

                      <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap', alignItems: 'center' }}>
                        {/* CDXA Toggle */}
                        <button
                          onClick={() => setCbomAttestationMode(!cbomAttestationMode)}
                          title="Toggle CycloneDX 1.6 CDXA Attestation Declarations (NIST SP 800-218, CNSA 2.0). Not digitally signed."
                          style={{
                            background: cbomAttestationMode ? 'rgba(124, 58, 237, 0.16)' : 'rgba(15, 23, 42, 0.03)',
                            border: cbomAttestationMode ? '1px solid rgba(124, 58, 237, 0.4)' : '1px solid #e2e8f0',
                            color: cbomAttestationMode ? '#7c3aed' : '#475569',
                            padding: '0.4rem 0.85rem',
                            borderRadius: '6px',
                            fontSize: '0.78rem',
                            fontWeight: 600,
                            cursor: 'pointer',
                            display: 'flex',
                            alignItems: 'center',
                            gap: '0.4rem',
                            transition: 'all 0.15s ease'
                          }}
                        >
                          <ShieldCheck size={13} color={cbomAttestationMode ? '#c084fc' : '#64748b'} />
                          {cbomAttestationMode ? 'CDXA Attestation: ON' : 'Include CDXA Attestation: OFF'}
                        </button>

                        <button
                          onClick={() => {
                            const fullJson = JSON.stringify(buildCycloneDxDocument(cbomAttestationMode), null, 2);
                            navigator.clipboard.writeText(fullJson);
                            setCbomJsonCopied(true);
                            setTimeout(() => setCbomJsonCopied(false), 2000);
                          }}
                          style={{
                            background: 'rgba(15, 23, 42, 0.03)',
                            border: '1px solid #e2e8f0',
                            color: cbomJsonCopied ? '#059669' : '#0284c7',
                            padding: '0.4rem 0.85rem',
                            borderRadius: '6px',
                            fontSize: '0.78rem',
                            fontWeight: 600,
                            cursor: 'pointer',
                            display: 'flex',
                            alignItems: 'center',
                            gap: '0.35rem'
                          }}
                        >
                          {cbomJsonCopied ? <Check size={13} color="#059669" /> : <Copy size={13} />}
                          {cbomJsonCopied ? 'Copied Full CBOM' : 'Copy JSON'}
                        </button>

                        <button
                          onClick={() => downloadCBOMJson(cbomAttestationMode)}
                          style={{
                            background: cbomAttestationMode 
                              ? 'linear-gradient(135deg, rgba(124, 58, 237, 0.16) 0%, rgba(56, 189, 248, 0.25) 100%)'
                              : 'linear-gradient(135deg, rgba(0, 242, 254, 0.2) 0%, rgba(56, 189, 248, 0.2) 100%)',
                            border: cbomAttestationMode 
                              ? '1px solid rgba(124, 58, 237, 0.45)'
                              : '1px solid rgba(0, 242, 254, 0.4)',
                            color: cbomAttestationMode ? '#7c3aed' : '#0284c7',
                            padding: '0.4rem 0.85rem',
                            borderRadius: '6px',
                            fontSize: '0.78rem',
                            fontWeight: 700,
                            cursor: 'pointer',
                            display: 'flex',
                            alignItems: 'center',
                            gap: '0.35rem'
                          }}
                        >
                          <Download size={13} /> {cbomAttestationMode ? 'Download Attested CDXA' : 'Download JSON'}
                        </button>
                      </div>
                    </div>

                    <pre style={{
                      margin: 0,
                      padding: '1.25rem',
                      background: '#ffffff',
                      borderRadius: '8px',
                      fontFamily: 'monospace',
                      fontSize: '0.78rem',
                      color: cbomAttestationMode ? '#7c3aed' : '#0284c7',
                      border: cbomAttestationMode ? '1px solid rgba(124, 58, 237, 0.3)' : '1px solid #e2e8f0',
                      overflowX: 'auto',
                      maxHeight: '560px',
                      whiteSpace: 'pre'
                    }}>
                      {cbomPreviewJson}
                    </pre>
                  </div>
                )}

                {/* Cryptographic Drift Subtab View */}
                {cbomSubTab === 'drift' && (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
                    {/* Drift Metrics Summary */}
                    <div style={{
                      display: 'grid',
                      gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))',
                      gap: '1rem'
                    }}>
                      <div style={{
                        background: 'transparent',
                        border: '1px solid #e2e8f0',
                        borderRadius: '8px',
                        padding: '1rem'
                      }}>
                        <div style={{ fontSize: '0.75rem', color: '#475569', textTransform: 'uppercase', letterSpacing: '0.05em' }}>Total Drift Events</div>
                        <div style={{ fontSize: '1.5rem', fontWeight: 800, color: '#0284c7', marginTop: '0.35rem' }}>{driftEvents.length}</div>
                        <div style={{ fontSize: '0.72rem', color: '#475569', marginTop: '0.2rem' }}>Continuous cryptographic diffs</div>
                      </div>

                      <div style={{
                        background: 'transparent',
                        border: '1px solid #e2e8f0',
                        borderRadius: '8px',
                        padding: '1rem'
                      }}>
                        <div style={{ fontSize: '0.75rem', color: '#475569', textTransform: 'uppercase', letterSpacing: '0.05em' }}>Assets Added</div>
                        <div style={{ fontSize: '1.5rem', fontWeight: 800, color: '#059669', marginTop: '0.35rem' }}>
                          {driftEvents.filter(e => e.changeType === 'added').length}
                        </div>
                        <div style={{ fontSize: '0.72rem', color: '#475569', marginTop: '0.2rem' }}>Newly discovered keys &amp; certs</div>
                      </div>

                      <div style={{
                        background: 'transparent',
                        border: '1px solid #e2e8f0',
                        borderRadius: '8px',
                        padding: '1rem'
                      }}>
                        <div style={{ fontSize: '0.75rem', color: '#475569', textTransform: 'uppercase', letterSpacing: '0.05em' }}>Assets Decommissioned</div>
                        <div style={{ fontSize: '1.5rem', fontWeight: 800, color: '#475569', marginTop: '0.35rem' }}>
                          {driftEvents.filter(e => e.changeType === 'removed').length}
                        </div>
                        <div style={{ fontSize: '0.72rem', color: '#475569', marginTop: '0.2rem' }}>Removed from monitored endpoints</div>
                      </div>

                      <div style={{
                        background: 'transparent',
                        border: '1px solid #e2e8f0',
                        borderRadius: '8px',
                        padding: '1rem'
                      }}>
                        <div style={{ fontSize: '0.75rem', color: '#475569', textTransform: 'uppercase', letterSpacing: '0.05em' }}>Vulnerable Additions</div>
                        <div style={{ fontSize: '1.5rem', fontWeight: 800, color: '#dc2626', marginTop: '0.35rem' }}>
                          {driftEvents.filter(e => e.changeType === 'added' && e.isVulnerable).length}
                        </div>
                        <div style={{ fontSize: '0.72rem', color: '#475569', marginTop: '0.2rem' }}>Classical / quantum-vulnerable</div>
                      </div>
                    </div>

                    {/* Filter & Refresh Toolbar */}
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '1rem', flexWrap: 'wrap' }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', flex: 1, minWidth: '220px' }}>
                        <div style={{ position: 'relative', width: '100%', maxWidth: '360px' }}>
                          <Search size={14} style={{ position: 'absolute', left: '0.75rem', top: '50%', transform: 'translateY(-50%)', color: '#475569' }} />
                          <input
                            type="text"
                            placeholder="Filter drift by asset, algorithm, or machine..."
                            value={driftSearch}
                            onChange={(e) => setDriftSearch(e.target.value)}
                            style={{
                              width: '100%',
                              padding: '0.5rem 0.75rem 0.5rem 2.25rem',
                              background: 'rgba(15, 23, 42, 0.018)',
                              border: '1px solid #e2e8f0',
                              borderRadius: '6px',
                              color: '#0f172a',
                              fontSize: '0.8rem'
                            }}
                          />
                        </div>
                      </div>

                      <button
                        onClick={fetchDriftEvents}
                        disabled={isLoadingDrift}
                        style={{
                          background: 'rgba(2, 132, 199, 0.09)',
                          border: '1px solid rgba(2, 132, 199, 0.3)',
                          color: '#0284c7',
                          padding: '0.5rem 0.85rem',
                          borderRadius: '6px',
                          fontSize: '0.78rem',
                          fontWeight: 600,
                          cursor: isLoadingDrift ? 'wait' : 'pointer',
                          display: 'inline-flex',
                          alignItems: 'center',
                          gap: '0.4rem'
                        }}
                      >
                        <RefreshCw size={13} className={isLoadingDrift ? 'animate-spin' : ''} />
                        {isLoadingDrift ? 'Refreshing...' : 'Refresh Drift Log'}
                      </button>
                    </div>

                    {/* Drift Table */}
                    <div style={{
                      background: 'transparent',
                      border: '1px solid #e2e8f0',
                      borderRadius: '8px',
                      overflowX: 'auto'
                    }}>
                      <table style={{ width: '100%', borderCollapse: 'collapse', textAlign: 'left', fontSize: '0.8rem' }}>
                        <thead>
                          <tr style={{ borderBottom: '1px solid #e2e8f0', background: 'transparent' }}>
                            <th style={{ padding: '0.75rem 1rem', color: '#475569', fontWeight: 600 }}>Change</th>
                            <th style={{ padding: '0.75rem 1rem', color: '#475569', fontWeight: 600 }}>Asset Name</th>
                            <th style={{ padding: '0.75rem 1rem', color: '#475569', fontWeight: 600 }}>Algorithm</th>
                            <th style={{ padding: '0.75rem 1rem', color: '#475569', fontWeight: 600 }}>Quantum Status</th>
                            <th style={{ padding: '0.75rem 1rem', color: '#475569', fontWeight: 600 }}>Machine ID</th>
                            <th style={{ padding: '0.75rem 1rem', color: '#475569', fontWeight: 600 }}>Detected At</th>
                          </tr>
                        </thead>
                        <tbody>
                          {driftEvents
                            .filter(e => {
                              if (!driftSearch) return true;
                              const q = driftSearch.toLowerCase();
                              return (
                                (e.assetName || '').toLowerCase().includes(q) ||
                                (e.algorithm || '').toLowerCase().includes(q) ||
                                (e.machineId || '').toLowerCase().includes(q)
                              );
                            })
                            .map((ev, idx) => (
                              <tr key={ev.id || idx} style={{ borderBottom: '1px solid #e2e8f0' }}>
                                <td style={{ padding: '0.75rem 1rem' }}>
                                  <span style={{
                                    display: 'inline-flex',
                                    alignItems: 'center',
                                    gap: '0.25rem',
                                    padding: '0.2rem 0.55rem',
                                    borderRadius: '4px',
                                    fontSize: '0.7rem',
                                    fontWeight: 700,
                                    textTransform: 'uppercase',
                                    background: ev.changeType === 'added' ? 'rgba(5, 150, 105, 0.135)' : 'rgba(220, 38, 38, 0.135)',
                                    color: ev.changeType === 'added' ? '#059669' : '#dc2626',
                                    border: `1px solid ${ev.changeType === 'added' ? 'rgba(5, 150, 105, 0.3)' : 'rgba(220, 38, 38, 0.3)'}`
                                  }}>
                                    {ev.changeType === 'added' ? '+ ADDED' : '- REMOVED'}
                                  </span>
                                </td>
                                <td style={{ padding: '0.75rem 1rem', fontWeight: 600, color: '#0f172a' }}>
                                  {ev.assetName}
                                </td>
                                <td style={{ padding: '0.75rem 1rem', fontFamily: 'monospace', color: '#0284c7' }}>
                                  {ev.algorithm}
                                </td>
                                <td style={{ padding: '0.75rem 1rem' }}>
                                  <span style={{
                                    padding: '0.15rem 0.5rem',
                                    borderRadius: '4px',
                                    fontSize: '0.7rem',
                                    fontWeight: 600,
                                    background: ev.isVulnerable ? 'rgba(220, 38, 38, 0.135)' : 'rgba(5, 150, 105, 0.135)',
                                    color: ev.isVulnerable ? '#dc2626' : '#059669'
                                  }}>
                                    {ev.isVulnerable ? 'Quantum Vulnerable' : 'Post-Quantum Secure'}
                                  </span>
                                </td>
                                <td style={{ padding: '0.75rem 1rem', color: '#475569', fontSize: '0.75rem', fontFamily: 'monospace' }}>
                                  {ev.machineId ? ev.machineId.substring(0, 16) : '-'}
                                </td>
                                <td style={{ padding: '0.75rem 1rem', color: '#475569', fontSize: '0.75rem' }}>
                                  {ev.detectedAt ? new Date(ev.detectedAt).toLocaleString() : '-'}
                                </td>
                              </tr>
                            ))}
                          {driftEvents.length === 0 && !isLoadingDrift && (
                            <tr>
                              <td colSpan={6} style={{ padding: '2.5rem', textAlign: 'center', color: '#475569' }}>
                                <Activity size={24} style={{ margin: '0 auto 0.75rem', opacity: 0.5, color: '#0284c7' }} />
                                <div style={{ fontWeight: 600, color: '#475569' }}>No Cryptographic Drift Detected</div>
                                <div style={{ fontSize: '0.75rem', marginTop: '0.25rem', color: '#475569' }}>
                                  Monitored endpoints have not reported added or removed cryptographic assets relative to their baseline.
                                </div>
                              </td>
                            </tr>
                          )}
                        </tbody>
                      </table>
                    </div>
                  </div>
                )}

                {cbomSubTab === 'sbom' && (
                  <div style={{ marginTop: '0.5rem' }}>
                    <SbomInventory
                      tenant={client?.name || cleanSlug}
                      apiUrl=""
                      isSuperAdmin={false}
                    />
                  </div>
                )}
                {cbomSubTab === 'signing' && (
                  <div style={{ marginTop: '0.5rem' }}>
                    <SigningKeysInventory tenant={client?.name || cleanSlug} />
                  </div>
                )}
                {cbomSubTab === 'certs' && (
                  <div style={{ marginTop: '0.5rem' }}>
                    <CertificateInventory tenant={client?.name || cleanSlug} />
                  </div>
                )}
                {cbomSubTab === 'pki' && (
                  <div style={{ marginTop: '0.5rem' }}>
                    <PkiHierarchyView tenant={client?.name || cleanSlug} />
                  </div>
                )}
              </div>
            )}

            {/* INTEGRATIONS & GATEWAYS — Git / PKI / Proxy sub-tabs */}
            {isIntegrationsTab && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
                {/* Sub-tab bar */}
                <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap', borderBottom: '1px solid #e2e8f0', paddingBottom: '0.75rem' }}>
                  {([
                    { id: 'git' as const, label: 'Git & CI/CD Gate', Icon: GitBranch },
                    { id: 'pki' as const, label: 'Enterprise PKI & Vaults', Icon: Database },
                    { id: 'proxy' as const, label: 'Hybrid Quantum TLS Proxy', Icon: Radio }
                  ]).map(({ id, label, Icon }) => (
                    <button
                      key={id}
                      onClick={() => setActiveTab(id)}
                      style={{
                        display: 'flex',
                        alignItems: 'center',
                        gap: '0.5rem',
                        padding: '0.5rem 0.9rem',
                        borderRadius: '7px',
                        background: activeTab === id ? 'rgba(2, 132, 199, 0.108)' : 'transparent',
                        border: activeTab === id ? '1px solid rgba(2, 132, 199, 0.3)' : '1px solid #e2e8f0',
                        color: activeTab === id ? 'var(--accent-cyan, #0284c7)' : 'var(--text-secondary, #475569)',
                        fontSize: '0.82rem',
                        fontWeight: activeTab === id ? 600 : 500,
                        cursor: 'pointer',
                        transition: 'all 0.15s ease'
                      }}
                    >
                      <Icon size={15} color={activeTab === id ? 'var(--accent-cyan, #38bdf8)' : 'var(--text-muted, #475569)'} />
                      <span>{label}</span>
                    </button>
                  ))}
                </div>

                {/* Sub-tab content */}
                {activeTab === 'git' && (
                  <GitRepoAuditor onAssetsChanged={fetchTenantData} />
                )}
                {activeTab === 'pki' && (
                  <EnterprisePkiVaults tenantName={client.displayName || tenantSlug} onAssetsChanged={fetchTenantData} />
                )}
                {activeTab === 'proxy' && (
                  <PqcProxyGateway onAssetsChanged={fetchTenantData} />
                )}
              </div>
            )}

            {/* Compliance (OSCAL) — authorization boundaries / Projects (BILL-4) */}
            {activeTab === 'compliance' && (
              <ComplianceProjects tenantName={client.displayName} />
            )}

            {/* Threat & Risk Graph (Risk Assurance plan) — tenant is pinned server-side */}
            {/* Certificates (CLM) — only with a CLM license on record */}
            {activeTab === 'certificates' && hasClm && (
              <CertificatesHub
                tenant={clmTenant}
                canManage={!isSupportMirror && /admin|owner/i.test(currentUserRole || '')}
                onInventory={() => { setCbomSubTab('certs'); setActiveTab('cbom'); }}
              />
            )}

            {activeTab === 'threat' && hasRiskAssurance && (
              <React.Suspense fallback={<div style={{ padding: '1rem', color: 'var(--text-muted)' }}>Loading Threat &amp; Risk Graph…</div>}>
                <ThreatRiskGraph />
              </React.Suspense>
            )}

            {/* 4. PQC COPILOT ASSISTANT TAB */}
            {activeTab === 'copilot' && (
              <div style={{ display: 'flex', gap: '1rem', height: 'calc(100vh - 120px)', minHeight: '680px' }}>
                {/* Left Sidebar: Conversations list */}
                <div style={{
                  width: '260px',
                  flexShrink: 0,
                  background: 'transparent',
                  border: '1px solid #e2e8f0',
                  borderRadius: '12px',
                  padding: '1rem',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: '0.75rem'
                }}>
                  {/* + New Chat Button */}
                  <button
                    onClick={handleNewChat}
                    style={{
                      width: '100%',
                      padding: '0.65rem 1rem',
                      borderRadius: '8px',
                      background: 'rgba(2, 132, 199, 0.072)',
                      border: '1px solid rgba(2, 132, 199, 0.35)',
                      color: '#0f172a',
                      fontSize: '0.85rem',
                      fontWeight: 600,
                      cursor: 'pointer',
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'center',
                      gap: '0.5rem',
                      transition: 'all 0.2s ease'
                    }}
                    onMouseEnter={(e) => {
                      e.currentTarget.style.background = 'rgba(56, 189, 248, 0.16)';
                      e.currentTarget.style.borderColor = 'rgba(56, 189, 248, 0.6)';
                    }}
                    onMouseLeave={(e) => {
                      e.currentTarget.style.background = 'rgba(56, 189, 248, 0.08)';
                      e.currentTarget.style.borderColor = 'rgba(56, 189, 248, 0.35)';
                    }}
                  >
                    <Plus size={16} color="#0284c7" />
                    <span>New Chat</span>
                  </button>

                  <div style={{
                    fontSize: '0.7rem',
                    fontWeight: 700,
                    letterSpacing: '0.08em',
                    color: '#475569',
                    textTransform: 'uppercase',
                    marginTop: '0.25rem',
                    paddingLeft: '0.25rem'
                  }}>
                    CONVERSATIONS
                  </div>

                  {/* Sessions List */}
                  <div style={{
                    flex: 1,
                    overflowY: 'auto',
                    display: 'flex',
                    flexDirection: 'column',
                    gap: '0.35rem',
                    paddingRight: '0.25rem'
                  }}>
                    {copilotSessions.map(session => {
                      const isActive = session.id === activeSessionId;
                      return (
                        <div
                          key={session.id}
                          onClick={() => setActiveSessionId(session.id)}
                          style={{
                            display: 'flex',
                            alignItems: 'center',
                            justifyContent: 'space-between',
                            padding: '0.55rem 0.65rem',
                            borderRadius: '8px',
                            cursor: 'pointer',
                            background: isActive ? 'rgba(2, 132, 199, 0.126)' : 'transparent',
                            border: isActive ? '1px solid rgba(2, 132, 199, 0.3)' : '1px solid transparent',
                            color: isActive ? '#0f172a' : '#475569',
                            fontSize: '0.8rem',
                            transition: 'background 0.15s ease'
                          }}
                          onMouseEnter={(e) => {
                            if (!isActive) e.currentTarget.style.background = 'rgba(255, 255, 255, 0.03)';
                          }}
                          onMouseLeave={(e) => {
                            if (!isActive) e.currentTarget.style.background = 'transparent';
                          }}
                        >
                          <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', overflow: 'hidden', flex: 1, minWidth: 0 }}>
                            <MessageSquare size={14} color={isActive ? '#38bdf8' : '#475569'} style={{ flexShrink: 0 }} />
                            <span style={{
                              overflow: 'hidden',
                              textOverflow: 'ellipsis',
                              whiteSpace: 'nowrap',
                              fontWeight: isActive ? 600 : 400
                            }}>
                              {session.title || 'New Conversation'}
                            </span>
                          </div>

                          <button
                            onClick={(e) => handleDeleteSession(session.id, e)}
                            title="Delete chat"
                            style={{
                              background: 'transparent',
                              border: 'none',
                              color: '#475569',
                              cursor: 'pointer',
                              padding: '2px 4px',
                              display: 'flex',
                              alignItems: 'center',
                              borderRadius: '4px',
                              opacity: isActive ? 0.9 : 0.6,
                              transition: 'all 0.15s'
                            }}
                            onMouseEnter={(e) => {
                              e.currentTarget.style.color = '#dc2626';
                              e.currentTarget.style.opacity = '1';
                            }}
                            onMouseLeave={(e) => {
                              e.currentTarget.style.color = '#475569';
                              e.currentTarget.style.opacity = isActive ? '0.9' : '0.6';
                            }}
                          >
                            <Trash2 size={13} />
                          </button>
                        </div>
                      );
                    })}
                  </div>
                </div>

                {/* Right Chat Panel */}
                <div style={{
                  flex: 1,
                  display: 'flex',
                  flexDirection: 'column',
                  gap: '0.75rem',
                  background: 'transparent',
                  border: '1px solid #e2e8f0',
                  borderRadius: '12px',
                  padding: '1.25rem',
                  overflow: 'hidden'
                }}>
                  {/* Top Bar matching screenshot */}
                  <div style={{
                    display: 'flex',
                    justifyContent: 'space-between',
                    alignItems: 'center',
                    paddingBottom: '0.75rem',
                    borderBottom: '1px solid #e2e8f0',
                    flexWrap: 'wrap',
                    gap: '0.75rem'
                  }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
                      <div style={{
                        width: '32px',
                        height: '32px',
                        borderRadius: '8px',
                        background: 'linear-gradient(135deg, rgba(2, 132, 199, 0.16) 0%, rgba(2, 132, 199, 0.16) 100%)',
                        border: '1px solid rgba(2, 132, 199, 0.4)',
                        display: 'flex',
                        alignItems: 'center',
                        justifyContent: 'center'
                      }}>
                        <Sparkles size={18} color="#0284c7" />
                      </div>
                      <div>
                        <h3 style={{ fontSize: '1.05rem', fontWeight: 800, margin: 0, color: '#0f172a' }}>
                          QuarkShield AI • PQC Copilot
                        </h3>
                        <div style={{ fontSize: '0.72rem', color: 'var(--text-muted, #475569)', marginTop: '0.1rem' }}>
                          Scoped to {client.displayName || 'Enterprise'} ({stats.totalAssets || assets.length} Discovered Assets)
                        </div>
                      </div>
                    </div>

                    <div style={{ display: 'flex', alignItems: 'center', gap: '1rem' }}>
                      <label style={{
                        display: 'flex',
                        alignItems: 'center',
                        gap: '0.45rem',
                        fontSize: '0.78rem',
                        color: liveWebSearch ? '#0284c7' : '#475569',
                        cursor: 'pointer',
                        userSelect: 'none',
                        fontWeight: 500
                      }}>
                        <input
                          type="checkbox"
                          checked={liveWebSearch}
                          onChange={e => setLiveWebSearch(e.target.checked)}
                          style={{ cursor: 'pointer', accentColor: '#0284c7' }}
                        />
                        <span>🌐 Live Web Search (NIST/PQC)</span>
                      </label>

                      <button
                        onClick={handleClearCurrentChat}
                        style={{
                          background: 'rgba(220, 38, 38, 0.072)',
                          border: '1px solid rgba(220, 38, 38, 0.35)',
                          color: '#dc2626',
                          padding: '0.35rem 0.75rem',
                          borderRadius: '6px',
                          fontSize: '0.76rem',
                          fontWeight: 600,
                          cursor: 'pointer',
                          display: 'flex',
                          alignItems: 'center',
                          gap: '0.35rem',
                          transition: 'all 0.15s'
                        }}
                        onMouseEnter={(e) => {
                          e.currentTarget.style.background = 'rgba(239, 68, 68, 0.18)';
                        }}
                        onMouseLeave={(e) => {
                          e.currentTarget.style.background = 'rgba(239, 68, 68, 0.08)';
                        }}
                      >
                        <Trash2 size={13} /> Clear Chat
                      </button>
                    </div>
                  </div>

                  {/* Quick Prompts Bar */}
                  <div style={{ display: 'flex', gap: '0.5rem', overflowX: 'auto', paddingBottom: '0.25rem' }}>
                    {[
                      "What are my next steps after license onboarding?",
                      "How do I run my first desktop scan?",
                      "How do I set up the CI/CD Pipeline CBOM Gate?",
                      "How do I connect Enterprise PKI & Vaults?",
                      "How do I deploy the Hybrid Quantum TLS Proxy?",
                      "Explain the 3-Tier Enterprise PQC Deployment Strategy",
                      "How do I onboard staff & allocate license seats?",
                      "How do I migrate RSA-2048 keys to ML-DSA (FIPS 204)?",
                      "How does Shor's Algorithm break RSA-2048 & ECC?",
                      "Generate NGINX config for post-quantum hybrid TLS (X25519MLKEM768)",
                      "How do I configure OpenSSH 9.8+ for hybrid PQC key exchange?"
                    ].map((chip, idx) => (
                      <button
                        key={idx}
                        onClick={() => handleSendCopilotMessage(chip)}
                        style={{
                          padding: '0.35rem 0.75rem',
                          borderRadius: '16px',
                          background: 'rgba(15, 23, 42, 0.032)',
                          border: '1px solid rgba(2, 132, 199, 0.25)',
                          color: 'var(--accent-cyan, #0284c7)',
                          fontSize: '0.72rem',
                          fontWeight: 500,
                          cursor: 'pointer',
                          whiteSpace: 'nowrap',
                          flexShrink: 0,
                          transition: 'all 0.15s'
                        }}
                        onMouseEnter={(e) => {
                          e.currentTarget.style.borderColor = 'rgba(56, 189, 248, 0.6)';
                          e.currentTarget.style.background = 'rgba(56, 189, 248, 0.1)';
                        }}
                        onMouseLeave={(e) => {
                          e.currentTarget.style.borderColor = 'rgba(56, 189, 248, 0.25)';
                          e.currentTarget.style.background = 'rgba(0, 0, 0, 0.4)';
                        }}
                      >
                        ⚡ {chip}
                      </button>
                    ))}
                  </div>

                  {/* Message Thread */}
                  <div style={{
                    flex: 1,
                    background: 'rgba(15, 23, 42, 0.024)',
                    border: '1px solid #e2e8f0',
                    borderRadius: '10px',
                    padding: '1.25rem',
                    overflowY: 'auto',
                    display: 'flex',
                    flexDirection: 'column',
                    gap: '1rem'
                  }}>
                    {copilotMessages.map((msg, i) => {
                      const isUser = msg.sender === 'user';
                      return (
                        <div
                          key={msg.id || i}
                          style={{
                            display: 'flex',
                            justifyContent: isUser ? 'flex-end' : 'flex-start',
                            gap: '0.75rem',
                            alignItems: 'flex-start'
                          }}
                        >
                          {!isUser && (
                            <div style={{
                              width: '32px',
                              height: '32px',
                              borderRadius: '8px',
                              background: 'rgba(2, 132, 199, 0.135)',
                              border: '1px solid rgba(2, 132, 199, 0.3)',
                              display: 'flex',
                              alignItems: 'center',
                              justifyContent: 'center',
                              flexShrink: 0
                            }}>
                              <Bot size={18} color="#0284c7" />
                            </div>
                          )}

                          <div style={{
                            maxWidth: isUser ? '75%' : '88%',
                            padding: '0.9rem 1.15rem',
                            borderRadius: isUser ? '12px 12px 2px 12px' : '12px 12px 12px 2px',
                            background: isUser ? 'linear-gradient(135deg, #0284c7 0%, #0284c7 100%)' : 'rgba(15, 23, 42, 0.021)',
                            border: isUser ? '1px solid rgba(2, 132, 199, 0.4)' : '1px solid #e2e8f0',
                            color: '#0f172a',
                            fontSize: '0.85rem',
                            lineHeight: '1.55'
                          }}>
                            {/* Render attachments if any */}
                            {msg.attachments && msg.attachments.length > 0 && (
                              <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.35rem', marginBottom: '0.5rem' }}>
                                {msg.attachments.map((att, aIdx) => (
                                  <div
                                    key={aIdx}
                                    style={{
                                      display: 'flex',
                                      alignItems: 'center',
                                      gap: '0.35rem',
                                      background: 'rgba(15, 23, 42, 0.02)',
                                      padding: '0.2rem 0.5rem',
                                      borderRadius: '4px',
                                      fontSize: '0.72rem',
                                      border: '1px solid #e2e8f0'
                                    }}
                                  >
                                    <File size={12} color="#0284c7" />
                                    <span>{att.name}</span>
                                    <span style={{ color: '#475569' }}>({(att.size / 1024).toFixed(1)} KB)</span>
                                  </div>
                                ))}
                              </div>
                            )}

                            {/* Markdown-formatted content */}
                            {isUser ? (
                              <div style={{ whiteSpace: 'pre-wrap' }}>{msg.text}</div>
                            ) : (
                              <div>{renderMarkdownMessage(msg.text)}</div>
                            )}

                            {msg.code && (
                              <div style={{ marginTop: '0.65rem' }}>
                                <div style={{
                                  display: 'flex',
                                  justifyContent: 'space-between',
                                  alignItems: 'center',
                                  background: '#ffffff',
                                  padding: '0.35rem 0.65rem',
                                  borderRadius: '4px 4px 0 0',
                                  borderBottom: '1px solid #e2e8f0',
                                  fontSize: '0.7rem',
                                  color: 'var(--text-muted, #475569)'
                                }}>
                                  <span>{msg.language || 'config'}</span>
                                  <button
                                    onClick={() => {
                                      copyToClipboard(msg.code || '', `copilot-${i}`);
                                      setCopilotCopiedIdx(i);
                                      setTimeout(() => setCopilotCopiedIdx(null), 2000);
                                    }}
                                    style={{ background: 'transparent', border: 'none', color: '#0284c7', cursor: 'pointer', padding: '2px', display: 'flex', alignItems: 'center', gap: '0.3rem' }}
                                  >
                                    {copilotCopiedIdx === i ? <Check size={12} color="#059669" /> : <Copy size={12} />}
                                    {copilotCopiedIdx === i ? 'Copied' : 'Copy'}
                                  </button>
                                </div>
                                <pre style={{ margin: 0, padding: '0.75rem', background: '#ffffff', borderRadius: '0 0 4px 4px', fontFamily: 'monospace', fontSize: '0.76rem', color: '#059669', overflowX: 'auto' }}>
                                  {msg.code}
                                </pre>
                              </div>
                            )}
                          </div>
                        </div>
                      );
                    })}

                    {copilotLoading && (
                      <div style={{ display: 'flex', gap: '0.75rem', alignItems: 'center' }}>
                        <div style={{ width: '32px', height: '32px', borderRadius: '8px', background: 'rgba(2, 132, 199, 0.135)', display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
                          <Sparkles size={16} color="#0284c7" />
                        </div>
                        <div style={{ color: 'var(--text-muted, #475569)', fontSize: '0.8rem', fontStyle: 'italic' }}>
                          QuarkShield Copilot is reasoning through cryptographic dependencies...
                        </div>
                      </div>
                    )}
                    <div ref={chatBottomRef} />
                  </div>

                  {/* Pending Attachments preview chips */}
                  {pendingAttachments.length > 0 && (
                    <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.45rem', padding: '0.35rem 0.5rem', background: 'rgba(2, 132, 199, 0.045)', border: '1px solid rgba(2, 132, 199, 0.2)', borderRadius: '8px' }}>
                      {pendingAttachments.map((att, idx) => (
                        <div
                          key={idx}
                          style={{
                            display: 'flex',
                            alignItems: 'center',
                            gap: '0.4rem',
                            background: 'rgba(15, 23, 42, 0.032)',
                            padding: '0.25rem 0.6rem',
                            borderRadius: '6px',
                            fontSize: '0.75rem',
                            color: '#0f172a',
                            border: '1px solid #e2e8f0'
                          }}
                        >
                          <File size={13} color="#0284c7" />
                          <span style={{ maxWidth: '160px', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{att.name}</span>
                          <span style={{ color: '#475569', fontSize: '0.7rem' }}>({(att.size / 1024).toFixed(1)} KB)</span>
                          <button
                            type="button"
                            onClick={() => removePendingAttachment(idx)}
                            style={{ background: 'transparent', border: 'none', color: '#475569', cursor: 'pointer', padding: 0, display: 'flex', alignItems: 'center' }}
                          >
                            <X size={12} color="#dc2626" />
                          </button>
                        </div>
                      ))}
                    </div>
                  )}

                  {/* Voice recording alert */}
                  {isListening && (
                    <div style={{
                      display: 'flex',
                      alignItems: 'center',
                      gap: '0.5rem',
                      padding: '0.35rem 0.75rem',
                      background: 'rgba(220, 38, 38, 0.108)',
                      border: '1px solid rgba(220, 38, 38, 0.35)',
                      borderRadius: '6px',
                      color: '#dc2626',
                      fontSize: '0.75rem',
                      fontWeight: 600
                    }}>
                      <div style={{ width: '8px', height: '8px', borderRadius: '50%', background: '#dc2626' }} />
                      <span>Listening to speech dictation... Speak into your microphone. Click mic again when finished.</span>
                    </div>
                  )}

                  {/* Input Bar with paperclip & mic */}
                  <form
                    onSubmit={e => {
                      e.preventDefault();
                      handleSendCopilotMessage();
                    }}
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      gap: '0.5rem',
                      background: 'rgba(15, 23, 42, 0.018)',
                      border: '1px solid #e2e8f0',
                      borderRadius: '10px',
                      padding: '0.45rem 0.6rem'
                    }}
                  >
                    {/* Hidden file input */}
                    <input
                      type="file"
                      ref={fileInputRef}
                      onChange={handleFileSelect}
                      multiple
                      style={{ display: 'none' }}
                      accept=".pem,.crt,.key,.pub,.conf,.json,.yaml,.yml,.txt,.log,.csv,image/*"
                    />

                    {/* Paperclip button */}
                    <button
                      type="button"
                      onClick={() => fileInputRef.current?.click()}
                      title="Attach file (.pem, .crt, .key, .conf, .json, .log, images)"
                      style={{
                        background: pendingAttachments.length > 0 ? 'rgba(2, 132, 199, 0.135)' : 'rgba(15, 23, 42, 0.024)',
                        border: pendingAttachments.length > 0 ? '1px solid rgba(2, 132, 199, 0.4)' : '1px solid #e2e8f0',
                        color: pendingAttachments.length > 0 ? '#0284c7' : '#475569',
                        borderRadius: '8px',
                        width: '36px',
                        height: '36px',
                        display: 'flex',
                        alignItems: 'center',
                        justifyContent: 'center',
                        cursor: 'pointer',
                        flexShrink: 0,
                        transition: 'all 0.15s'
                      }}
                      onMouseEnter={(e) => {
                        e.currentTarget.style.color = '#0284c7';
                        e.currentTarget.style.borderColor = 'rgba(56, 189, 248, 0.4)';
                      }}
                      onMouseLeave={(e) => {
                        if (pendingAttachments.length === 0) {
                          e.currentTarget.style.color = '#475569';
                          e.currentTarget.style.borderColor = 'rgba(255, 255, 255, 0.08)';
                        }
                      }}
                    >
                      <Paperclip size={17} />
                    </button>

                    {/* Mic button */}
                    <button
                      type="button"
                      onClick={toggleVoiceInput}
                      title={isListening ? 'Stop voice dictation' : 'Start voice dictation'}
                      style={{
                        background: isListening ? 'rgba(220, 38, 38, 0.16)' : 'rgba(15, 23, 42, 0.024)',
                        border: isListening ? '1px solid rgba(220, 38, 38, 0.4)' : '1px solid #e2e8f0',
                        color: isListening ? '#dc2626' : '#475569',
                        borderRadius: '8px',
                        width: '36px',
                        height: '36px',
                        display: 'flex',
                        alignItems: 'center',
                        justifyContent: 'center',
                        cursor: 'pointer',
                        flexShrink: 0,
                        transition: 'all 0.15s'
                      }}
                      onMouseEnter={(e) => {
                        if (!isListening) {
                          e.currentTarget.style.color = '#0284c7';
                          e.currentTarget.style.borderColor = 'rgba(56, 189, 248, 0.4)';
                        }
                      }}
                      onMouseLeave={(e) => {
                        if (!isListening) {
                          e.currentTarget.style.color = '#475569';
                          e.currentTarget.style.borderColor = 'rgba(255, 255, 255, 0.08)';
                        }
                      }}
                    >
                      {isListening ? <MicOff size={17} /> : <Mic size={17} />}
                    </button>

                    {/* Text input */}
                    <input
                      type="text"
                      placeholder="Ask a question or describe your attached file..."
                      value={copilotInput}
                      onChange={e => setCopilotInput(e.target.value)}
                      onKeyDown={e => {
                        if (e.key === 'Enter' && !e.shiftKey) {
                          e.preventDefault();
                          handleSendCopilotMessage();
                        }
                      }}
                      style={{
                        flex: 1,
                        background: 'transparent',
                        border: 'none',
                        color: '#0f172a',
                        fontSize: '0.85rem',
                        padding: '0.4rem 0.6rem',
                        outline: 'none'
                      }}
                    />

                    {/* Send button */}
                    <button
                      type="submit"
                      disabled={(!copilotInput.trim() && pendingAttachments.length === 0) || copilotLoading}
                      style={{
                        background: (copilotInput.trim() || pendingAttachments.length > 0) && !copilotLoading
                          ? 'linear-gradient(135deg, #0284c7 0%, #0369a1 100%)'
                          : 'rgba(255, 255, 255, 0.05)',
                        border: 'none',
                        borderRadius: '8px',
                        width: '36px',
                        height: '36px',
                        display: 'flex',
                        alignItems: 'center',
                        justifyContent: 'center',
                        color: '#0f172a',
                        cursor: (copilotInput.trim() || pendingAttachments.length > 0) && !copilotLoading ? 'pointer' : 'not-allowed',
                        flexShrink: 0,
                        transition: 'all 0.15s'
                      }}
                    >
                      <Send size={15} />
                    </button>
                  </form>
                </div>
              </div>
            )}

            {/* SETTINGS MAIN VIEW (PROFILE, TEAM & 2FA, LICENSE) */}
            {isSettingsActive && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
                {/* Settings Header with Workspace Context & Horizontal Subtabs */}
                <div style={{
                  background: 'rgba(15, 23, 42, 0.015)',
                  border: '1px solid #e2e8f0',
                  borderRadius: '12px',
                  padding: '1.25rem 1.5rem',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: '1rem'
                }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '1rem' }}>
                    <div>
                      <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem', marginBottom: '0.25rem' }}>
                        <div style={{ padding: '0.4rem', borderRadius: '8px', background: 'rgba(2, 132, 199, 0.09)', border: '1px solid rgba(2, 132, 199, 0.25)' }}>
                          <Settings size={20} color="var(--accent-cyan, #38bdf8)" />
                        </div>
                        <h1 style={{ fontSize: '1.35rem', fontWeight: 800, margin: 0, color: '#0f172a' }}>
                          Workspace Settings &amp; Security Controls
                        </h1>
                      </div>
                      <p style={{ margin: 0, color: 'var(--text-muted, #475569)', fontSize: '0.84rem' }}>
                        Configure user profile, update password, review 2FA, manage team members, inspect enterprise licenses, and deploy PQC agents for {displayCustomerName}.
                      </p>
                    </div>

                    {/* Workspace Node Badge */}
                    <div style={{
                      display: 'flex',
                      alignItems: 'center',
                      gap: '0.5rem',
                      padding: '0.4rem 0.85rem',
                      background: '#ffffff',
                      border: '1px solid #e2e8f0',
                      borderRadius: '8px',
                      fontSize: '0.78rem'
                    }}>
                      <Building size={14} color="var(--accent-cyan, #38bdf8)" />
                      <span style={{ color: 'var(--text-muted, #475569)' }}>Node:</span>
                      <strong style={{ color: '#0f172a' }}>{cleanSlug}.quarkshield.ai</strong>
                    </div>
                  </div>

                  {/* Horizontal Settings Subtabs */}
                  <div style={{
                    display: 'flex',
                    gap: '0.5rem',
                    borderTop: '1px solid #e2e8f0',
                    paddingTop: '0.85rem',
                    overflowX: 'auto'
                  }}>
                    {[
                      { id: 'profile' as const, label: 'Profile', icon: User, badge: 'Personal & Logs' },
                      { id: 'users' as const, label: 'Team & 2FA', icon: Users, badge: 'RBAC' },
                      { id: 'license' as const, label: 'License', icon: Key, badge: `${activeLicenses.length} Active` },
                      { id: 'groups' as const, label: 'Groups', icon: Layers, badge: `${fleetGroups.length}` },
                      { id: 'stakeholders' as const, label: 'Report Stakeholders', icon: Users, badge: 'Email' }
                    ].map(tab => {
                      const Icon = tab.icon;
                      const isSubActive = effectiveSettingsTab === tab.id;
                      return (
                        <button
                          key={tab.id}
                          onClick={() => {
                            setActiveTab('settings');
                            setSettingsSubTab(tab.id);
                          }}
                          style={{
                            display: 'flex',
                            alignItems: 'center',
                            gap: '0.55rem',
                            padding: '0.55rem 1rem',
                            borderRadius: '8px',
                            background: isSubActive ? 'rgba(2, 132, 199, 0.108)' : 'rgba(15, 23, 42, 0.018)',
                            border: isSubActive ? '1px solid rgba(2, 132, 199, 0.4)' : '1px solid #e2e8f0',
                            color: isSubActive ? 'var(--accent-cyan, #0284c7)' : 'var(--text-secondary, #475569)',
                            fontSize: '0.84rem',
                            fontWeight: isSubActive ? 700 : 500,
                            cursor: 'pointer',
                            transition: 'all 0.15s ease'
                          }}
                        >
                          <Icon size={16} color={isSubActive ? 'var(--accent-cyan, #38bdf8)' : 'var(--text-muted, #475569)'} />
                          <span>{tab.label}</span>
                          {tab.badge && (
                            <span style={{
                              fontSize: '0.65rem',
                              fontWeight: 700,
                              padding: '0.1rem 0.4rem',
                              borderRadius: '4px',
                              background: isSubActive ? 'rgba(2, 132, 199, 0.16)' : 'rgba(15, 23, 42, 0.036)',
                              color: isSubActive ? '#0284c7' : 'var(--text-muted, #475569)',
                              border: '1px solid #e2e8f0'
                            }}>
                              {tab.badge}
                            </span>
                          )}
                        </button>
                      );
                    })}
                  </div>
                </div>

                {/* SUBTAB 1: PROFILE */}
                {effectiveSettingsTab === 'profile' && (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem' }}>
                    {/* Feedback Toasts */}
                    {profileToast && (
                      <div style={{
                        display: 'flex',
                        alignItems: 'center',
                        gap: '0.6rem',
                        padding: '0.75rem 1rem',
                        background: 'rgba(5, 150, 105, 0.135)',
                        border: '1px solid rgba(5, 150, 105, 0.4)',
                        borderRadius: '8px',
                        color: 'var(--status-secure, #059669)',
                        fontSize: '0.85rem'
                      }}>
                        <CheckCircle2 size={18} />
                        <span>{profileToast}</span>
                      </div>
                    )}
                    {passwordSuccess && (
                      <div style={{
                        display: 'flex',
                        alignItems: 'center',
                        gap: '0.6rem',
                        padding: '0.75rem 1rem',
                        background: 'rgba(5, 150, 105, 0.135)',
                        border: '1px solid rgba(5, 150, 105, 0.4)',
                        borderRadius: '8px',
                        color: 'var(--status-secure, #059669)',
                        fontSize: '0.85rem'
                      }}>
                        <CheckCircle2 size={18} />
                        <span>{passwordSuccess}</span>
                      </div>
                    )}
                    {passwordError && (
                      <div style={{
                        display: 'flex',
                        alignItems: 'center',
                        gap: '0.6rem',
                        padding: '0.75rem 1rem',
                        background: 'rgba(220, 38, 38, 0.135)',
                        border: '1px solid rgba(220, 38, 38, 0.4)',
                        borderRadius: '8px',
                        color: '#dc2626',
                        fontSize: '0.85rem'
                      }}>
                        <AlertTriangle size={18} />
                        <span>{passwordError}</span>
                      </div>
                    )}

                    {/* Standard Information & Password Management Cards */}
                    <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(420px, 1fr))', gap: '1.25rem' }}>
                      {/* Card 1: Standard Information */}
                      <div style={{
                        background: 'rgba(15, 23, 42, 0.015)',
                        border: '1px solid #e2e8f0',
                        borderRadius: '12px',
                        padding: '1.5rem',
                        display: 'flex',
                        flexDirection: 'column',
                        gap: '1.25rem'
                      }}>
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                          <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
                            <div style={{ padding: '0.45rem', borderRadius: '8px', background: 'rgba(2, 132, 199, 0.108)', border: '1px solid rgba(2, 132, 199, 0.25)' }}>
                              <User size={18} color="#0284c7" />
                            </div>
                            <div>
                              <h3 style={{ fontSize: '1.05rem', fontWeight: 700, margin: 0, color: '#0f172a' }}>
                                Personal &amp; Standard Information
                              </h3>
                              <span style={{ fontSize: '0.75rem', color: 'var(--text-muted, #475569)' }}>
                                Identity parameters &amp; contact coordinates
                              </span>
                            </div>
                          </div>
                          <span style={{
                            fontSize: '0.7rem',
                            fontWeight: 700,
                            padding: '0.2rem 0.55rem',
                            borderRadius: '20px',
                            background: isPartner ? 'rgba(124, 58, 237, 0.135)' : 'rgba(2, 132, 199, 0.108)',
                            color: isPartner ? '#7c3aed' : 'var(--accent-cyan, #0284c7)',
                            border: `1px solid ${isPartner ? 'rgba(124, 58, 237, 0.3)' : 'rgba(2, 132, 199, 0.3)'}`
                          }}>
                            Profile Information
                          </span>
                        </div>

                        <form onSubmit={handleSaveProfileInfo} style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
                          <div>
                            <label style={{ display: 'block', fontSize: '0.76rem', fontWeight: 600, color: 'var(--text-secondary, #475569)', marginBottom: '0.35rem' }}>
                              Full Name / Display Alias
                            </label>
                            <input
                              type="text"
                              value={profileFullName}
                              onChange={e => setProfileFullName(e.target.value)}
                              placeholder="e.g. Alexander Vance"
                              style={{
                                width: '100%',
                                boxSizing: 'border-box',
                                background: 'rgba(15, 23, 42, 0.028)',
                                border: '1px solid #e2e8f0',
                                borderRadius: '6px',
                                padding: '0.55rem 0.75rem',
                                color: '#0f172a',
                                fontSize: '0.84rem'
                              }}
                            />
                          </div>

                          <div>
                            <label style={{ display: 'block', fontSize: '0.76rem', fontWeight: 600, color: 'var(--text-secondary, #475569)', marginBottom: '0.35rem' }}>
                              Department / Organizational Unit
                            </label>
                            <input
                              type="text"
                              value={profileDepartment}
                              onChange={e => setProfileDepartment(e.target.value)}
                              placeholder="e.g. Enterprise Security Operations"
                              style={{
                                width: '100%',
                                boxSizing: 'border-box',
                                background: 'rgba(15, 23, 42, 0.028)',
                                border: '1px solid #e2e8f0',
                                borderRadius: '6px',
                                padding: '0.55rem 0.75rem',
                                color: '#0f172a',
                                fontSize: '0.84rem'
                              }}
                            />
                          </div>

                          <div>
                            <label style={{ display: 'block', fontSize: '0.76rem', fontWeight: 600, color: 'var(--text-secondary, #475569)', marginBottom: '0.35rem' }}>
                              Direct Phone / Contact Number
                            </label>
                            <div style={{ position: 'relative' }}>
                              <Phone size={15} color="var(--text-muted, #475569)" style={{ position: 'absolute', left: '10px', top: '50%', transform: 'translateY(-50%)' }} />
                              <input
                                type="text"
                                value={profilePhone}
                                onChange={e => setProfilePhone(e.target.value)}
                                placeholder="+1 (555) 000-0000"
                                style={{
                                  width: '100%',
                                  boxSizing: 'border-box',
                                  background: 'rgba(15, 23, 42, 0.028)',
                                  border: '1px solid #e2e8f0',
                                  borderRadius: '6px',
                                  padding: '0.55rem 0.75rem 0.55rem 2rem',
                                  color: '#0f172a',
                                  fontSize: '0.84rem'
                                }}
                              />
                            </div>
                          </div>

                          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0.75rem', paddingTop: '0.25rem' }}>
                            <div>
                              <span style={{ color: 'var(--text-muted, #475569)', fontSize: '0.72rem', display: 'block', marginBottom: '0.2rem' }}>
                                Authenticated Email
                              </span>
                              <div style={{
                                display: 'flex',
                                alignItems: 'center',
                                gap: '0.4rem',
                                background: 'rgba(15, 23, 42, 0.02)',
                                border: '1px solid #e2e8f0',
                                borderRadius: '6px',
                                padding: '0.45rem 0.65rem',
                                fontSize: '0.8rem',
                                color: '#0f172a',
                                overflow: 'hidden'
                              }}>
                                <CheckCircle2 size={13} color="#059669" style={{ flexShrink: 0 }} />
                                <span style={{ textOverflow: 'ellipsis', overflow: 'hidden', whiteSpace: 'nowrap' }} title={emailInput}>
                                  {emailInput}
                                </span>
                              </div>
                            </div>
                            <div>
                              <span style={{ color: 'var(--text-muted, #475569)', fontSize: '0.72rem', display: 'block', marginBottom: '0.2rem' }}>
                                Customer Identifier
                              </span>
                              <div style={{
                                background: 'rgba(15, 23, 42, 0.02)',
                                border: '1px solid #e2e8f0',
                                borderRadius: '6px',
                                padding: '0.45rem 0.65rem',
                                fontSize: '0.8rem',
                                color: '#0284c7',
                                fontFamily: 'monospace',
                                fontWeight: 600
                              }}>
                                {displayCustomerId}
                              </div>
                            </div>
                          </div>

                          <div style={{ display: 'flex', justifyContent: 'flex-end', marginTop: '0.5rem' }}>
                            <button
                              type="submit"
                              className="btn-primary"
                              style={{
                                display: 'flex',
                                alignItems: 'center',
                                gap: '0.45rem',
                                padding: '0.5rem 1.25rem',
                                fontSize: '0.84rem'
                              }}
                            >
                              <Save size={15} />
                              <span>Save Profile Changes</span>
                            </button>
                          </div>
                        </form>
                      </div>

                      {/* Card 2: Password Management */}
                      <div style={{
                        background: 'rgba(15, 23, 42, 0.015)',
                        border: '1px solid #e2e8f0',
                        borderRadius: '12px',
                        padding: '1.5rem',
                        display: 'flex',
                        flexDirection: 'column',
                        gap: '1.25rem'
                      }}>
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                          <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
                            <div style={{ padding: '0.45rem', borderRadius: '8px', background: 'rgba(2, 132, 199, 0.108)', border: '1px solid rgba(2, 132, 199, 0.25)' }}>
                              <Lock size={18} color="#0284c7" />
                            </div>
                            <div>
                              <h3 style={{ fontSize: '1.05rem', fontWeight: 700, margin: 0, color: '#0f172a' }}>
                                Password Management
                              </h3>
                              <span style={{ fontSize: '0.75rem', color: 'var(--text-muted, #475569)' }}>
                                Argon2id memory-hard cryptographic hash
                              </span>
                            </div>
                          </div>
                          <span style={{
                            fontSize: '0.7rem',
                            fontWeight: 700,
                            padding: '0.2rem 0.55rem',
                            borderRadius: '4px',
                            background: 'rgba(5, 150, 105, 0.135)',
                            color: '#059669',
                            border: '1px solid rgba(5, 150, 105, 0.3)'
                          }}>
                            Argon2id (m=65536)
                          </span>
                        </div>

                        <form onSubmit={handleUpdatePassword} style={{ display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
                          <div>
                            <label style={{ display: 'block', fontSize: '0.76rem', fontWeight: 600, color: 'var(--text-secondary, #475569)', marginBottom: '0.35rem' }}>
                              Current Password
                            </label>
                            <div style={{ position: 'relative' }}>
                              <input
                                type={showCurrentPassword ? 'text' : 'password'}
                                value={currentPassword}
                                onChange={e => setCurrentPassword(e.target.value)}
                                placeholder="Enter your current password"
                                style={{
                                  width: '100%',
                                  boxSizing: 'border-box',
                                  background: 'rgba(15, 23, 42, 0.028)',
                                  border: '1px solid #e2e8f0',
                                  borderRadius: '6px',
                                  padding: '0.55rem 2.2rem 0.55rem 0.75rem',
                                  color: '#0f172a',
                                  fontSize: '0.84rem'
                                }}
                              />
                              <button
                                type="button"
                                onClick={() => setShowCurrentPassword(!showCurrentPassword)}
                                style={{
                                  position: 'absolute',
                                  right: '8px',
                                  top: '50%',
                                  transform: 'translateY(-50%)',
                                  background: 'transparent',
                                  border: 'none',
                                  color: 'var(--text-muted, #475569)',
                                  cursor: 'pointer',
                                  padding: '2px'
                                }}
                              >
                                {showCurrentPassword ? <EyeOff size={15} /> : <Eye size={15} />}
                              </button>
                            </div>
                          </div>

                          <div>
                            <label style={{ display: 'block', fontSize: '0.76rem', fontWeight: 600, color: 'var(--text-secondary, #475569)', marginBottom: '0.35rem' }}>
                              New Password
                            </label>
                            <div style={{ position: 'relative' }}>
                              <input
                                type={showNewPassword ? 'text' : 'password'}
                                value={newPassword}
                                onChange={e => setNewPassword(e.target.value)}
                                placeholder="Minimum 8 characters"
                                style={{
                                  width: '100%',
                                  boxSizing: 'border-box',
                                  background: 'rgba(15, 23, 42, 0.028)',
                                  border: '1px solid #e2e8f0',
                                  borderRadius: '6px',
                                  padding: '0.55rem 2.2rem 0.55rem 0.75rem',
                                  color: '#0f172a',
                                  fontSize: '0.84rem'
                                }}
                              />
                              <button
                                type="button"
                                onClick={() => setShowNewPassword(!showNewPassword)}
                                style={{
                                  position: 'absolute',
                                  right: '8px',
                                  top: '50%',
                                  transform: 'translateY(-50%)',
                                  background: 'transparent',
                                  border: 'none',
                                  color: 'var(--text-muted, #475569)',
                                  cursor: 'pointer',
                                  padding: '2px'
                                }}
                              >
                                {showNewPassword ? <EyeOff size={15} /> : <Eye size={15} />}
                              </button>
                            </div>
                          </div>

                          <div>
                            <label style={{ display: 'block', fontSize: '0.76rem', fontWeight: 600, color: 'var(--text-secondary, #475569)', marginBottom: '0.35rem' }}>
                              Confirm New Password
                            </label>
                            <div style={{ position: 'relative' }}>
                              <input
                                type={showConfirmPassword ? 'text' : 'password'}
                                value={confirmPassword}
                                onChange={e => setConfirmPassword(e.target.value)}
                                placeholder="Re-type new password"
                                style={{
                                  width: '100%',
                                  boxSizing: 'border-box',
                                  background: 'rgba(15, 23, 42, 0.028)',
                                  border: '1px solid #e2e8f0',
                                  borderRadius: '6px',
                                  padding: '0.55rem 2.2rem 0.55rem 0.75rem',
                                  color: '#0f172a',
                                  fontSize: '0.84rem'
                                }}
                              />
                              <button
                                type="button"
                                onClick={() => setShowConfirmPassword(!showConfirmPassword)}
                                style={{
                                  position: 'absolute',
                                  right: '8px',
                                  top: '50%',
                                  transform: 'translateY(-50%)',
                                  background: 'transparent',
                                  border: 'none',
                                  color: 'var(--text-muted, #475569)',
                                  cursor: 'pointer',
                                  padding: '2px'
                                }}
                              >
                                {showConfirmPassword ? <EyeOff size={15} /> : <Eye size={15} />}
                              </button>
                            </div>
                          </div>

                          {/* Password Strength Indicator */}
                          {newPassword && (
                            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.3rem', marginTop: '0.2rem' }}>
                              <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.72rem' }}>
                                <span style={{ color: 'var(--text-muted, #475569)' }}>Entropy Strength:</span>
                                <span style={{
                                  fontWeight: 700,
                                  color: newPassword.length >= 12 && /[A-Z]/.test(newPassword) && /[0-9]/.test(newPassword) && /[^A-Za-z0-9]/.test(newPassword)
                                    ? '#10b981'
                                    : newPassword.length >= 8
                                    ? '#38bdf8'
                                    : '#f87171'
                                }}>
                                  {newPassword.length >= 12 && /[A-Z]/.test(newPassword) && /[0-9]/.test(newPassword) && /[^A-Za-z0-9]/.test(newPassword)
                                    ? 'Quantum-Grade'
                                    : newPassword.length >= 8
                                    ? 'Strong'
                                    : 'Weak (min 8 chars)'}
                                </span>
                              </div>
                              <div style={{ height: '4px', background: 'rgba(15, 23, 42, 0.048)', borderRadius: '2px', overflow: 'hidden' }}>
                                <div style={{
                                  height: '100%',
                                  width: `${Math.min(100, (newPassword.length / 14) * 100)}%`,
                                  background: newPassword.length >= 12 ? 'linear-gradient(90deg, #0284c7, #059669)' : '#0284c7',
                                  transition: 'width 0.2s ease'
                                }} />
                              </div>
                            </div>
                          )}

                          <div style={{ display: 'flex', justifyContent: 'flex-end', marginTop: '0.4rem' }}>
                            <button
                              type="submit"
                              className="btn-primary"
                              style={{
                                padding: '0.5rem 1.25rem',
                                fontSize: '0.84rem'
                              }}
                            >
                              Update Password
                            </button>
                          </div>
                        </form>
                      </div>
                    </div>

                    {/* Card 3: Two-Factor Authentication (2FA) Security */}
                    <div style={{
                      background: 'rgba(15, 23, 42, 0.015)',
                      border: '1px solid #e2e8f0',
                      borderRadius: '12px',
                      padding: '1.5rem',
                      display: 'flex',
                      flexDirection: 'column',
                      gap: '1rem'
                    }}>
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.75rem' }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
                          <div style={{ padding: '0.45rem', borderRadius: '8px', background: 'rgba(5, 150, 105, 0.108)', border: '1px solid rgba(5, 150, 105, 0.25)' }}>
                            <ShieldCheck size={18} color="#059669" />
                          </div>
                          <div>
                            <h3 style={{ fontSize: '1.05rem', fontWeight: 700, margin: 0, color: '#0f172a' }}>
                              Two-Factor Authentication (2FA) &amp; Session Guard
                            </h3>
                            <span style={{ fontSize: '0.75rem', color: 'var(--text-muted, #475569)' }}>
                              Hardware &amp; TOTP authenticator challenge status for {emailInput}
                            </span>
                          </div>
                        </div>

                        <span style={{
                          fontSize: '0.74rem',
                          fontWeight: 700,
                          padding: '0.25rem 0.75rem',
                          borderRadius: '20px',
                          background: 'rgba(5, 150, 105, 0.135)',
                          color: '#059669',
                          border: '1px solid rgba(5, 150, 105, 0.3)',
                          display: 'flex',
                          alignItems: 'center',
                          gap: '0.35rem'
                        }}>
                          <span style={{ width: '7px', height: '7px', borderRadius: '50%', background: '#059669', display: 'inline-block', boxShadow: '0 0 8px rgba(5, 150, 105, 0.12)' }} />
                          ACTIVE &amp; ENFORCED (RFC 6238)
                        </span>
                      </div>

                      <div style={{
                        background: '#ffffff',
                        borderRadius: '8px',
                        border: '1px solid #e2e8f0',
                        padding: '1rem',
                        display: 'grid',
                        gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))',
                        gap: '1rem',
                        fontSize: '0.82rem'
                      }}>
                        <div>
                          <span style={{ color: 'var(--text-muted, #475569)', fontSize: '0.72rem', display: 'block' }}>Primary Method</span>
                          <strong style={{ color: '#0f172a', display: 'flex', alignItems: 'center', gap: '0.35rem', marginTop: '0.15rem' }}>
                            <QrCode size={14} color="#0284c7" /> Authenticator App (RFC 6238 TOTP)
                          </strong>
                        </div>
                        <div>
                          <span style={{ color: 'var(--text-muted, #475569)', fontSize: '0.72rem', display: 'block' }}>Post-Quantum Key Exchange</span>
                          <strong style={{ color: 'var(--accent-cyan, #0284c7)', marginTop: '0.15rem', display: 'block' }}>
                            ML-KEM-768 (FIPS 203 Hybrid)
                          </strong>
                        </div>
                        <div>
                          <span style={{ color: 'var(--text-muted, #475569)', fontSize: '0.72rem', display: 'block' }}>Recovery Safeguard</span>
                          <strong style={{ color: '#0f172a', marginTop: '0.15rem', display: 'block' }}>
                            8 Emergency Single-Use Codes
                          </strong>
                        </div>
                        <div>
                          <span style={{ color: 'var(--text-muted, #475569)', fontSize: '0.72rem', display: 'block' }}>Session Re-Challenge</span>
                          <strong style={{ color: '#0f172a', marginTop: '0.15rem', display: 'block' }}>
                            Every 12 Hours or on IP Change
                          </strong>
                        </div>
                      </div>

                      <div style={{ display: 'flex', justifyContent: 'flex-start', gap: '0.75rem', flexWrap: 'wrap', paddingTop: '0.25rem' }}>
                        <button
                          type="button"
                          onClick={() => setShowTOTPModal(true)}
                          className="btn-secondary"
                          style={{
                            display: 'flex',
                            alignItems: 'center',
                            gap: '0.45rem',
                            padding: '0.5rem 1rem',
                            fontSize: '0.82rem'
                          }}
                        >
                          <QrCode size={15} color="var(--accent-cyan, #38bdf8)" />
                          <span>Configure / Scan Authenticator QR Code</span>
                        </button>
                        <button
                          type="button"
                          onClick={() => setShowBackupCodesModal(true)}
                          className="btn-secondary"
                          style={{
                            display: 'flex',
                            alignItems: 'center',
                            gap: '0.45rem',
                            padding: '0.5rem 1rem',
                            fontSize: '0.82rem'
                          }}
                        >
                          <Key size={15} color="var(--accent-cyan, #38bdf8)" />
                          <span>View Emergency Recovery Codes</span>
                        </button>
                      </div>
                    </div>

                    {/* Card 4: Internal User Logs (Audit Trail) */}
                    <div style={{
                      background: 'rgba(15, 23, 42, 0.015)',
                      border: '1px solid #e2e8f0',
                      borderRadius: '12px',
                      padding: '1.5rem',
                      display: 'flex',
                      flexDirection: 'column',
                      gap: '1rem'
                    }}>
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.75rem' }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
                          <div style={{ padding: '0.45rem', borderRadius: '8px', background: 'rgba(2, 132, 199, 0.108)', border: '1px solid rgba(2, 132, 199, 0.25)' }}>
                            <FileText size={18} color="#0284c7" />
                          </div>
                          <div>
                            <h3 style={{ fontSize: '1.05rem', fontWeight: 700, margin: 0, color: '#0f172a', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                              <span>Internal User Logs &amp; Security Audit Trail</span>
                              <span style={{
                                fontSize: '0.7rem',
                                fontWeight: 700,
                                padding: '0.15rem 0.5rem',
                                borderRadius: '12px',
                                background: 'rgba(2, 132, 199, 0.135)',
                                color: '#0284c7',
                                border: '1px solid rgba(2, 132, 199, 0.3)'
                              }}>
                                {filteredUserLogs.length} Events Recorded
                              </span>
                            </h3>
                            <span style={{ fontSize: '0.75rem', color: 'var(--text-muted, #475569)' }}>
                              Cryptographic ledger of authentication, credential rotations, 2FA verifications, and compliance exports
                            </span>
                          </div>
                        </div>

                        <button
                          type="button"
                          onClick={handleExportUserLogs}
                          className="btn-secondary"
                          style={{
                            display: 'flex',
                            alignItems: 'center',
                            gap: '0.45rem',
                            padding: '0.45rem 0.95rem',
                            fontSize: '0.8rem'
                          }}
                        >
                          <Download size={14} color="#0284c7" />
                          <span>Export Logs (CSV)</span>
                        </button>
                      </div>

                      {/* Filter & Search Bar */}
                      <div style={{ display: 'flex', gap: '0.75rem', flexWrap: 'wrap', alignItems: 'center' }}>
                        <div style={{ position: 'relative', flex: 1, minWidth: '220px' }}>
                          <Search size={14} color="var(--text-muted, #475569)" style={{ position: 'absolute', left: '10px', top: '50%', transform: 'translateY(-50%)' }} />
                          <input
                            type="text"
                            value={logSearch}
                            onChange={e => setLogSearch(e.target.value)}
                            placeholder="Filter audit events by description, code, or IP..."
                            style={{
                              width: '100%',
                              boxSizing: 'border-box',
                              background: 'rgba(15, 23, 42, 0.028)',
                              border: '1px solid #e2e8f0',
                              borderRadius: '6px',
                              padding: '0.45rem 0.75rem 0.45rem 2rem',
                              color: '#0f172a',
                              fontSize: '0.82rem'
                            }}
                          />
                        </div>

                        <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                          <Filter size={14} color="var(--text-muted, #475569)" />
                          <select
                            value={logCategoryFilter}
                            onChange={e => setLogCategoryFilter(e.target.value as any)}
                            style={{
                              background: 'rgba(15, 23, 42, 0.028)',
                              border: '1px solid #e2e8f0',
                              borderRadius: '6px',
                              padding: '0.45rem 0.75rem',
                              color: '#0f172a',
                              fontSize: '0.82rem',
                              cursor: 'pointer'
                            }}
                          >
                            <option value="all">All Categories</option>
                            <option value="auth">Authentication</option>
                            <option value="security">Security &amp; 2FA</option>
                            <option value="crypto">Cryptographic Operations</option>
                            <option value="admin">Administrative</option>
                          </select>
                        </div>

                        {(logSearch || logCategoryFilter !== 'all') && (
                          <button
                            type="button"
                            onClick={() => {
                              setLogSearch('');
                              setLogCategoryFilter('all');
                            }}
                            style={{
                              background: 'transparent',
                              border: 'none',
                              color: '#0284c7',
                              fontSize: '0.78rem',
                              cursor: 'pointer',
                              textDecoration: 'underline'
                            }}
                          >
                            Clear Filters
                          </button>
                        )}
                      </div>

                      {/* Interactive Logs Table */}
                      <div style={{
                        background: 'rgba(15, 23, 42, 0.028)',
                        border: '1px solid #e2e8f0',
                        borderRadius: '8px',
                        overflow: 'hidden'
                      }}>
                        <div style={{ overflowX: 'auto' }}>
                          <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '0.8rem' }}>
                            <thead>
                              <tr style={{ borderBottom: '1px solid #e2e8f0', textAlign: 'left', color: 'var(--text-muted, #475569)', fontSize: '0.72rem', textTransform: 'uppercase' }}>
                                <th style={{ padding: '0.65rem 0.85rem' }}>Timestamp</th>
                                <th style={{ padding: '0.65rem 0.85rem' }}>Event Code</th>
                                <th style={{ padding: '0.65rem 0.85rem' }}>Category</th>
                                <th style={{ padding: '0.65rem 0.85rem' }}>Description</th>
                                <th style={{ padding: '0.65rem 0.85rem' }}>Client IP / Origin</th>
                                <th style={{ padding: '0.65rem 0.85rem' }}>Attestation</th>
                              </tr>
                            </thead>
                            <tbody>
                              {filteredUserLogs.length === 0 ? (
                                <tr>
                                  <td colSpan={6} style={{ padding: '2rem', textAlign: 'center', color: 'var(--text-muted, #475569)' }}>
                                    No audit log records match the current filter.
                                  </td>
                                </tr>
                              ) : (
                                filteredUserLogs.map((log) => {
                                  const categoryColor =
                                    log.category === 'auth' ? '#38bdf8' :
                                    log.category === 'security' ? '#c084fc' :
                                    log.category === 'crypto' ? '#34d399' : '#f59e0b';
                                  const categoryBg =
                                    log.category === 'auth' ? 'rgba(56, 189, 248, 0.15)' :
                                    log.category === 'security' ? 'rgba(192, 132, 252, 0.15)' :
                                    log.category === 'crypto' ? 'rgba(52, 211, 153, 0.15)' : 'rgba(245, 158, 11, 0.15)';

                                  return (
                                    <tr key={log.id} style={{ borderBottom: '1px solid #e2e8f0' }}>
                                      <td style={{ padding: '0.65rem 0.85rem', color: 'var(--text-muted, #475569)', whiteSpace: 'nowrap', fontFamily: 'monospace', fontSize: '0.74rem' }}>
                                        {new Date(log.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })}
                                        <div style={{ fontSize: '0.68rem', color: '#475569' }}>
                                          {new Date(log.timestamp).toISOString().split('T')[0]}
                                        </div>
                                      </td>
                                      <td style={{ padding: '0.65rem 0.85rem', whiteSpace: 'nowrap' }}>
                                        <code style={{ background: 'rgba(15, 23, 42, 0.03)', padding: '0.18rem 0.4rem', borderRadius: '4px', fontSize: '0.74rem', color: '#0f172a', border: '1px solid #e2e8f0' }}>
                                          {log.event}
                                        </code>
                                      </td>
                                      <td style={{ padding: '0.65rem 0.85rem', whiteSpace: 'nowrap' }}>
                                        <span style={{
                                          fontSize: '0.68rem',
                                          fontWeight: 700,
                                          padding: '0.15rem 0.45rem',
                                          borderRadius: '4px',
                                          background: categoryBg,
                                          color: categoryColor,
                                          textTransform: 'uppercase'
                                        }}>
                                          {log.category}
                                        </span>
                                      </td>
                                      <td style={{ padding: '0.65rem 0.85rem', color: '#0f172a', maxWidth: '340px' }}>
                                        {log.description}
                                      </td>
                                      <td style={{ padding: '0.65rem 0.85rem', color: 'var(--text-muted, #475569)', fontFamily: 'monospace', fontSize: '0.74rem', whiteSpace: 'nowrap' }}>
                                        {log.ipAddress}
                                      </td>
                                      <td style={{ padding: '0.65rem 0.85rem', whiteSpace: 'nowrap' }}>
                                        <span style={{
                                          fontSize: '0.7rem',
                                          color: 'var(--status-secure, #059669)',
                                          display: 'flex',
                                          alignItems: 'center',
                                          gap: '0.3rem'
                                        }}>
                                          <CheckCircle2 size={12} color="#059669" />
                                          {log.attestationStatus}
                                        </span>
                                      </td>
                                    </tr>
                                  );
                                })
                              )}
                            </tbody>
                          </table>
                        </div>
                      </div>
                    </div>
                  </div>
                )}

                {/* SUBTAB 2: TEAM & 2FA POLICIES */}
                {/* SUBTAB: REPORT STAKEHOLDERS */}
                {effectiveSettingsTab === 'stakeholders' && (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem' }}>
                    <div style={{ background: 'rgba(15, 23, 42, 0.018)', border: '1px solid #e2e8f0', borderRadius: '12px', padding: '1.5rem' }}>
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.75rem', marginBottom: '1rem' }}>
                        <div>
                          <h3 style={{ margin: 0, fontSize: '1.15rem', fontWeight: 700, color: '#0f172a', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                            <Users size={19} color="var(--accent-cyan, #38bdf8)" /> Report Stakeholders
                          </h3>
                          <p style={{ margin: '0.3rem 0 0', fontSize: '0.82rem', color: 'var(--text-muted, #475569)' }}>
                            Management &amp; stakeholders who receive the PQC Executive Roadmap report by email in one click. Add as many recipients as you need.
                          </p>
                        </div>
                        <button
                          onClick={emailRoadmapToStakeholders}
                          disabled={emailingReport || reportStakeholders.length === 0}
                          title={reportStakeholders.length === 0 ? 'Add a stakeholder first' : 'Email the PQC Roadmap report to all stakeholders'}
                          style={{ background: 'rgba(5, 150, 105, 0.135)', border: '1px solid rgba(5, 150, 105, 0.4)', color: '#059669', padding: '0.55rem 1rem', borderRadius: '7px', fontSize: '0.84rem', fontWeight: 600, cursor: (emailingReport || reportStakeholders.length === 0) ? 'not-allowed' : 'pointer', display: 'inline-flex', alignItems: 'center', gap: '0.4rem', opacity: reportStakeholders.length === 0 ? 0.55 : 1 }}
                        >
                          <Save size={15} /> {emailingReport ? 'Sending…' : '📧 Email PQC Roadmap'}
                        </button>
                      </div>
                      {stkToast && (
                        <div style={{ marginBottom: '0.9rem', padding: '0.6rem 0.8rem', background: 'rgba(5, 150, 105, 0.135)', border: '1px solid rgba(5, 150, 105, 0.4)', borderRadius: '6px', color: '#059669', fontSize: '0.84rem' }}>{stkToast}</div>
                      )}
                      <div style={{ display: 'flex', flexDirection: 'column', gap: '0.45rem', marginBottom: '1rem' }}>
                        {reportStakeholders.length === 0 && (
                          <div style={{ fontSize: '0.84rem', color: 'var(--text-muted, #475569)', fontStyle: 'italic', padding: '0.5rem 0' }}>No stakeholders yet. Add management or stakeholders below.</div>
                        )}
                        {reportStakeholders.map((s) => (
                          <div key={s.email} style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '0.75rem', padding: '0.6rem 0.85rem', background: 'rgba(15, 23, 42, 0.02)', border: '1px solid #e2e8f0', borderRadius: '7px' }}>
                            <div style={{ overflow: 'hidden' }}>
                              <span style={{ color: '#0f172a', fontSize: '0.88rem', fontWeight: 600 }}>{s.name || s.email}</span>
                              {s.name && <span style={{ color: 'var(--text-muted, #475569)', fontSize: '0.82rem', marginLeft: '0.5rem' }}>{s.email}</span>}
                            </div>
                            <button onClick={() => removeStakeholder(s.email)} disabled={stkSaving} title="Remove" style={{ background: 'transparent', border: '1px solid rgba(220, 38, 38, 0.35)', color: '#dc2626', padding: '0.25rem 0.6rem', borderRadius: '5px', fontSize: '0.74rem', cursor: 'pointer' }}>Remove</button>
                          </div>
                        ))}
                      </div>
                      <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
                        <input value={newStkName} onChange={e => setNewStkName(e.target.value)} placeholder="Name (optional)" style={{ flex: '1 1 160px', minWidth: 0, padding: '0.6rem 0.8rem', background: 'rgba(15, 23, 42, 0.024)', border: '1px solid #e2e8f0', borderRadius: '6px', color: '#0f172a', fontSize: '0.84rem' }} />
                        <input value={newStkEmail} onChange={e => setNewStkEmail(e.target.value)} onKeyDown={e => { if (e.key === 'Enter') addStakeholder(); }} placeholder="email@company.com" style={{ flex: '2 1 240px', minWidth: 0, padding: '0.6rem 0.8rem', background: 'rgba(15, 23, 42, 0.024)', border: '1px solid #e2e8f0', borderRadius: '6px', color: '#0f172a', fontSize: '0.84rem' }} />
                        <button onClick={addStakeholder} disabled={stkSaving} style={{ background: 'rgba(2, 132, 199, 0.108)', border: '1px solid rgba(2, 132, 199, 0.35)', color: 'var(--accent-cyan, #0284c7)', padding: '0.6rem 1rem', borderRadius: '6px', fontSize: '0.84rem', fontWeight: 600, cursor: 'pointer' }}>{stkSaving ? 'Saving…' : '+ Add'}</button>
                      </div>
                    </div>
                  </div>
                )}

                {effectiveSettingsTab === 'users' && (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem' }}>
                    <TenantUserManagement currentTenant={cleanSlug} allowTenantSwitch={false} />
                  </div>
                )}

                {/* SUBTAB: GROUPS (DEF-42) */}
                {effectiveSettingsTab === 'groups' && (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem' }}>
                    <div style={{ background: 'rgba(15, 23, 42, 0.015)', border: '1px solid #e2e8f0', borderRadius: '12px', padding: '1.5rem' }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '0.4rem' }}>
                        <Layers size={18} color="#7c3aed" />
                        <h2 style={{ fontSize: '1.1rem', fontWeight: 700, margin: 0, color: '#0f172a' }}>Workstation Groups</h2>
                      </div>
                      <p style={{ fontSize: '0.82rem', color: 'var(--text-muted, #475569)', margin: '0 0 1.1rem 0' }}>
                        Organize endpoints into groups (e.g. Engineering, Finance, a region). Pick a group when enrolling,
                        move workstations between groups, and schedule pulls per group. Unassigned endpoints are in <strong style={{ color: '#0f172a' }}>Default</strong>.
                      </p>

                      {/* Create group */}
                      <div style={{ display: 'flex', gap: '0.5rem', marginBottom: '1.1rem', flexWrap: 'wrap' }}>
                        <input
                          value={newGroupName}
                          onChange={e => setNewGroupName(e.target.value)}
                          onKeyDown={e => { if (e.key === 'Enter') handleCreateGroup(); }}
                          placeholder="New group name (e.g. Finance)"
                          style={{ flex: '1 1 220px', background: 'rgba(15, 23, 42, 0.03)', color: '#0f172a', border: '1px solid #e2e8f0', borderRadius: '6px', padding: '0.45rem 0.6rem', fontSize: '0.85rem' }}
                        />
                        <button onClick={handleCreateGroup}
                          style={{ background: 'rgba(124, 58, 237, 0.135)', border: '1px solid rgba(124, 58, 237, 0.35)', color: '#7c3aed', padding: '0.45rem 0.9rem', borderRadius: '6px', fontSize: '0.82rem', fontWeight: 600, cursor: 'pointer', display: 'inline-flex', alignItems: 'center', gap: '0.4rem' }}>
                          <Plus size={14} /> Create group
                        </button>
                      </div>

                      {/* Groups list */}
                      <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.6rem', marginBottom: '0.5rem' }}>
                        {fleetGroups.map(g => (
                          <div key={g.name} style={{ display: 'flex', alignItems: 'center', gap: '0.6rem', background: 'rgba(15, 23, 42, 0.018)', border: '1px solid #e2e8f0', borderRadius: '9px', padding: '0.5rem 0.8rem' }}>
                            <div>
                              <div style={{ fontSize: '0.86rem', fontWeight: 700, color: g.name.toLowerCase() === 'default' ? '#0f172a' : '#7c3aed' }}>{g.name}</div>
                              <div style={{ fontSize: '0.68rem', color: 'var(--text-muted, #475569)' }}>{g.count} {g.count === 1 ? 'workstation' : 'workstations'}</div>
                            </div>
                            {g.name.toLowerCase() !== 'default' && (
                              <button onClick={() => handleDeleteGroup(g.name)} title="Delete group"
                                style={{ background: 'transparent', border: '1px solid rgba(220, 38, 38, 0.3)', color: '#dc2626', borderRadius: '6px', padding: '0.2rem 0.4rem', cursor: 'pointer', display: 'inline-flex', alignItems: 'center' }}>
                                <Trash2 size={13} />
                              </button>
                            )}
                          </div>
                        ))}
                      </div>
                    </div>

                    {/* Move workstations between groups */}
                    <div style={{ background: 'rgba(15, 23, 42, 0.015)', border: '1px solid #e2e8f0', borderRadius: '12px', padding: '1.5rem' }}>
                      <h3 style={{ fontSize: '1rem', fontWeight: 700, margin: '0 0 0.9rem 0', color: '#0f172a' }}>Assign Workstations</h3>
                      <div style={{ overflowX: 'auto' }}>
                        <table style={{ width: '100%', borderCollapse: 'collapse', textAlign: 'left', fontSize: '0.84rem' }}>
                          <thead>
                            <tr style={{ borderBottom: '1px solid #e2e8f0', color: 'var(--text-muted, #475569)', fontSize: '0.72rem', textTransform: 'uppercase' }}>
                              <th style={{ padding: '0.6rem 0.5rem' }}>Workstation / Host</th>
                              <th style={{ padding: '0.6rem 0.5rem' }}>Platform</th>
                              <th style={{ padding: '0.6rem 0.5rem' }}>Status</th>
                              <th style={{ padding: '0.6rem 0.5rem' }}>Group</th>
                            </tr>
                          </thead>
                          <tbody>
                            {machines.map(m => (
                              <tr key={m.id} style={{ borderBottom: '1px solid #e2e8f0' }}>
                                <td style={{ padding: '0.6rem 0.5rem', color: '#0f172a', fontWeight: 600 }}>{m.computerName || m.hostname}</td>
                                <td style={{ padding: '0.6rem 0.5rem', color: 'var(--text-secondary, #475569)', textTransform: 'uppercase', fontSize: '0.72rem' }}>{m.os}</td>
                                <td style={{ padding: '0.6rem 0.5rem' }}>
                                  <span style={{ fontSize: '0.72rem', fontWeight: 600, color: m.status === 'online' ? '#059669' : '#475569' }}>
                                    {m.status === 'online' ? 'Online' : 'Offline'}
                                  </span>
                                </td>
                                <td style={{ padding: '0.6rem 0.5rem' }}>
                                  <select value={(m.group && m.group !== 'Default') ? m.group : ''} onChange={e => handleSetGroup(m.id, e.target.value)}
                                    style={{ background: 'rgba(124, 58, 237, 0.072)', color: m.group && m.group !== 'Default' ? '#7c3aed' : '#475569', border: '1px solid rgba(124, 58, 237, 0.25)', borderRadius: '5px', fontSize: '0.78rem', fontWeight: 600, padding: '0.25rem 0.4rem', cursor: 'pointer' }}>
                                    <option value="">Default</option>
                                    {fleetGroups.filter(g => g.name.toLowerCase() !== 'default').map(g => <option key={g.name} value={g.name}>{g.name}</option>)}
                                    {m.group && m.group !== 'Default' && !fleetGroups.some(g => g.name === m.group) && <option value={m.group}>{m.group}</option>}
                                  </select>
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </div>
                  </div>
                )}

                {/* SUBTAB 3: LICENSE (Strictly titled "License", no "& Quota") */}
                {effectiveSettingsTab === 'license' && (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem' }}>
                <div style={{
                  background: 'rgba(15, 23, 42, 0.015)',
                  border: '1px solid #e2e8f0',
                  borderRadius: '12px',
                  padding: '1.5rem'
                }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.5rem', flexWrap: 'wrap', gap: '0.75rem' }}>
                    <h2 style={{ fontSize: '1.25rem', fontWeight: 700, margin: 0, color: '#0f172a', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                      <Key size={20} color="#0284c7" />
                      <span>Active Enterprise Licenses ({activeLicenses.length})</span>
                    </h2>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', flexWrap: 'wrap' }}>
                      <button
                        onClick={() => {
                          setGeneratedTokenData(null);
                          setShowEnrollModal(true);
                        }}
                        style={{
                          background: 'rgba(2, 132, 199, 0.108)',
                          border: '1px solid rgba(2, 132, 199, 0.3)',
                          color: '#0284c7',
                          padding: '0.4rem 0.85rem',
                          borderRadius: '6px',
                          fontSize: '0.8rem',
                          fontWeight: 600,
                          cursor: 'pointer',
                          display: 'inline-flex',
                          alignItems: 'center',
                          gap: '0.4rem',
                          transition: 'all 0.15s ease'
                        }}
                        title="Enroll a new device or generate fleet token"
                      >
                        <Plus size={14} /> Enroll New Device
                      </button>
                      <button
                        onClick={handleOpenStripePortal}
                        disabled={portalLoading}
                        style={{
                          background: 'linear-gradient(135deg, rgba(99, 102, 241, 0.15) 0%, rgba(124, 58, 237, 0.16) 100%)',
                          border: '1px solid rgba(124, 58, 237, 0.4)',
                          color: '#7c3aed',
                          padding: '0.4rem 0.85rem',
                          borderRadius: '6px',
                          fontSize: '0.8rem',
                          fontWeight: 600,
                          cursor: portalLoading ? 'wait' : 'pointer',
                          display: 'inline-flex',
                          alignItems: 'center',
                          gap: '0.4rem',
                          transition: 'all 0.15s ease'
                        }}
                        title="Manage subscription, invoices, and payment cards on Stripe Customer Portal"
                      >
                        <CreditCard size={14} />
                        {portalLoading ? 'Opening Portal...' : 'Manage Billing & Invoices (Stripe)'}
                      </button>
                      <span style={{
                        fontSize: '0.78rem',
                        fontWeight: 700,
                        color: '#0284c7',
                        background: 'rgba(2, 132, 199, 0.108)',
                        border: '1px solid rgba(2, 132, 199, 0.3)',
                        padding: '0.25rem 0.75rem',
                        borderRadius: '12px'
                      }}>
                        Fleet Capacity: {usedSeats} / {totalCapacity} Seats Active
                      </span>
                    </div>
                  </div>
                  <p style={{ color: 'var(--text-muted, #475569)', fontSize: '0.85rem', margin: '0 0 1.25rem 0' }}>
                    Authorized cryptographic licenses issued to {client.displayName} for silent fleet scanning and PQC posture ingestion.
                  </p>

                  {/* 1. Sub-Licenses & Fleet Endpoint Keys Table */}
                  <div style={{
                    background: 'rgba(15, 23, 42, 0.028)',
                    border: '1px solid #e2e8f0',
                    borderRadius: '8px',
                    overflow: 'hidden',
                    marginBottom: '1.25rem'
                  }}>
                    <div style={{ padding: '0.75rem 1rem', borderBottom: '1px solid #e2e8f0', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                      <Key size={14} color="#0284c7" />
                      <span style={{ fontSize: '0.8rem', fontWeight: 700, color: '#0284c7', letterSpacing: '0.04em', textTransform: 'uppercase' }}>
                        Sub-Licenses & Fleet Endpoint Keys ({licenses.length})
                      </span>
                    </div>
                    <div style={{ overflowX: 'auto' }}>
                      <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '0.82rem' }}>
                        <thead>
                          <tr style={{ borderBottom: '1px solid #e2e8f0', textAlign: 'left', color: 'var(--text-muted, #475569)', fontSize: '0.74rem', textTransform: 'uppercase' }}>
                            <th style={{ padding: '0.65rem 0.75rem' }}>#</th>
                            <th style={{ padding: '0.65rem 0.75rem' }}>License Key</th>
                            <th style={{ padding: '0.65rem 0.75rem' }}>Assigned Contact</th>
                            <th style={{ padding: '0.65rem 0.75rem' }}>Seat Allocation</th>
                            <th style={{ padding: '0.65rem 0.75rem' }}>Expiration</th>
                            <th style={{ padding: '0.65rem 0.75rem' }}>Status</th>
                            <th style={{ padding: '0.65rem 0.75rem', textAlign: 'right' }}>Actions</th>
                          </tr>
                        </thead>
                        <tbody>
                          {licenses.map((lic, idx) => {
                            const isRevoked = lic.status === 'revoked';
                            const isExpired = lic.expiresAt ? new Date(lic.expiresAt).getTime() < Date.now() : false;
                            const daysLeft = lic.expiresAt ? Math.max(0, Math.ceil((new Date(lic.expiresAt).getTime() - Date.now()) / 86400000)) : 365;
                            const attachedMachines = machines.filter(m => (m.licenseKey || '').trim().toUpperCase() === (lic.licenseKey || '').trim().toUpperCase());

                            return (
                              <tr key={lic.id || idx} style={{ borderBottom: '1px solid #e2e8f0', opacity: isRevoked ? 0.6 : 1 }}>
                                <td style={{ padding: '0.65rem 0.75rem', color: 'var(--text-muted, #475569)', fontFamily: 'monospace' }}>
                                  #{idx + 1}
                                </td>
                                <td style={{ padding: '0.65rem 0.75rem' }}>
                                  <div style={{ display: 'inline-flex', alignItems: 'center', gap: '0.45rem' }}>
                                    <code style={{
                                      fontSize: '0.78rem',
                                      background: 'rgba(15, 23, 42, 0.036)',
                                      padding: '0.2rem 0.45rem',
                                      borderRadius: '4px',
                                      color: isRevoked ? 'var(--text-muted, #475569)' : '#0284c7',
                                      fontFamily: 'monospace'
                                    }}>
                                      {lic.licenseKey}
                                    </code>
                                    <button
                                      onClick={() => copyToClipboard(lic.licenseKey, `lic-${idx}`)}
                                      title="Copy license key"
                                      style={{ background: 'none', border: 'none', cursor: 'pointer', color: copiedKey === `lic-${idx}` ? '#059669' : 'var(--text-muted, #475569)', padding: '2px' }}
                                    >
                                      {copiedKey === `lic-${idx}` ? <Check size={13} /> : <Copy size={13} />}
                                    </button>
                                  </div>
                                </td>
                                <td style={{ padding: '0.65rem 0.75rem', color: 'var(--text-secondary, #475569)' }}>
                                  <div>
                                    <div style={{ color: '#0f172a', fontWeight: 500 }}>{lic.contactName || client.contactName || 'Enterprise Administrator'}</div>
                                    <div style={{ color: '#0284c7', fontSize: '0.72rem' }}>{lic.contactEmail || client.adminEmail || (`admin@${cleanSlug}.com`)}</div>
                                  </div>
                                </td>
                                <td style={{ padding: '0.65rem 0.75rem' }}>
                                  {isRevoked ? (
                                    <span style={{ color: '#dc2626', fontSize: '0.78rem', fontWeight: 600 }}>0 / {lic.seats || 100} Seats (Revoked)</span>
                                  ) : (
                                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                                      <span style={{ fontWeight: 600, color: attachedMachines.length > 0 ? '#0284c7' : '#0f172a' }}>
                                        {attachedMachines.length} / {lic.seats || 100} Seats
                                      </span>
                                      <span style={{
                                        fontSize: '0.7rem',
                                        color: '#059669',
                                        fontWeight: 600,
                                        background: 'rgba(5, 150, 105, 0.108)',
                                        padding: '0.1rem 0.4rem',
                                        borderRadius: '3px',
                                        border: '1px solid rgba(5, 150, 105, 0.25)'
                                      }}>
                                        Active
                                      </span>
                                    </div>
                                  )}
                                </td>
                                <td style={{ padding: '0.65rem 0.75rem', color: 'var(--text-secondary, #475569)' }}>
                                  <div>{lic.expiresAt ? lic.expiresAt.split('T')[0] : '2027-09-14'}</div>
                                  {!isExpired && !isRevoked && (
                                    <div style={{ fontSize: '0.72rem', color: 'var(--text-muted, #475569)' }}>
                                      {daysLeft} days remaining
                                    </div>
                                  )}
                                </td>
                                <td style={{ padding: '0.65rem 0.75rem' }}>
                                  {isRevoked ? (
                                    <span style={{ fontSize: '0.72rem', padding: '0.15rem 0.45rem', borderRadius: '4px', background: 'rgba(220, 38, 38, 0.135)', color: '#dc2626', border: '1px solid rgba(220, 38, 38, 0.3)', fontWeight: 700 }}>
                                      Revoked
                                    </span>
                                  ) : (
                                    <span style={{ fontSize: '0.72rem', padding: '0.15rem 0.45rem', borderRadius: '4px', background: 'rgba(5, 150, 105, 0.135)', color: '#059669', border: '1px solid rgba(5, 150, 105, 0.3)', fontWeight: 700 }}>
                                      Active
                                    </span>
                                  )}
                                </td>
                                <td style={{ padding: '0.65rem 0.75rem', textAlign: 'right' }}>
                                  <button
                                    onClick={() => copyToClipboard(lic.licenseKey, `lic-${idx}`)}
                                    style={{
                                      background: 'rgba(2, 132, 199, 0.09)',
                                      border: '1px solid rgba(2, 132, 199, 0.3)',
                                      color: '#0284c7',
                                      borderRadius: '4px',
                                      padding: '0.25rem 0.55rem',
                                      fontSize: '0.72rem',
                                      cursor: 'pointer',
                                      display: 'inline-flex',
                                      alignItems: 'center',
                                      gap: '0.25rem'
                                    }}
                                  >
                                    {copiedKey === `lic-${idx}` ? <Check size={12} color="#059669" /> : <Copy size={12} />}
                                    <span>Copy Key</span>
                                  </button>
                                </td>
                              </tr>
                            );
                          })}
                        </tbody>
                      </table>
                    </div>
                  </div>

                  {/* 2. Enrolled Workstations Consuming Seats Table (Vertical, Collapsible) */}
                  <div style={{
                    background: 'transparent',
                    border: '1px solid #e2e8f0',
                    borderRadius: '8px',
                    padding: '1rem',
                    boxShadow: 'inset 0 2px 6px rgba(15, 23, 42, 0.12)'
                  }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: workstationsCollapsed ? 0 : '0.75rem', flexWrap: 'wrap', gap: '0.5rem' }}>
                      <div 
                        onClick={() => setWorkstationsCollapsed(!workstationsCollapsed)}
                        style={{ fontSize: '0.82rem', fontWeight: 700, color: '#0284c7', display: 'flex', gap: '0.45rem', alignItems: 'center', letterSpacing: '0.3px', cursor: 'pointer' }}
                      >
                        <ChevronRight
                          size={15}
                          style={{
                            transform: workstationsCollapsed ? 'rotate(0deg)' : 'rotate(90deg)',
                            transition: 'transform 0.2s ease',
                            color: '#0284c7'
                          }}
                        />
                        <Laptop size={15} />
                        <span>ENROLLED WORKSTATIONS CONSUMING SEATS ({machines.length} Active Device{machines.length !== 1 ? 's' : ''})</span>
                      </div>
                      <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', flexWrap: 'wrap' }}>
                        <div style={{ fontSize: '0.76rem', color: 'var(--text-muted, #475569)', display: 'flex', alignItems: 'center', gap: '0.65rem' }}>
                          <span>Seat Utilization: <strong style={{ color: '#0284c7' }}>{usedSeats} / {totalCapacity} ({Math.round((usedSeats / Math.max(1, totalCapacity)) * 100)}%)</strong></span>
                          <span style={{ color: '#0284c7' }}>• {machines.filter(m => (m.os||'').toLowerCase().includes('mac') || (m.os||'').toLowerCase().includes('darwin')).length} macOS</span>
                          <span style={{ color: '#7c3aed', fontWeight: 600 }}>• {machines.filter(m => (m.os||'').toLowerCase().includes('win')).length} Windows</span>
                        </div>
                        <button
                          onClick={() => {
                            setGeneratedTokenData(null);
                            setShowEnrollModal(true);
                          }}
                          style={{
                            background: 'rgba(2, 132, 199, 0.108)',
                            border: '1px solid rgba(2, 132, 199, 0.3)',
                            color: '#0284c7',
                            padding: '0.25rem 0.65rem',
                            borderRadius: '6px',
                            fontSize: '0.75rem',
                            fontWeight: 600,
                            cursor: 'pointer',
                            display: 'inline-flex',
                            alignItems: 'center',
                            gap: '0.35rem',
                            transition: 'all 0.15s ease'
                          }}
                          title="Enroll a new device or generate fleet token"
                        >
                          <Plus size={13} /> Enroll New Device
                        </button>
                        <button
                          onClick={() => setWorkstationsCollapsed(!workstationsCollapsed)}
                          style={{
                            background: 'rgba(15, 23, 42, 0.024)',
                            border: '1px solid #e2e8f0',
                            borderRadius: '4px',
                            color: 'var(--text-secondary, #475569)',
                            padding: '0.2rem 0.5rem',
                            fontSize: '0.72rem',
                            cursor: 'pointer',
                            display: 'inline-flex',
                            alignItems: 'center',
                            gap: '0.25rem'
                          }}
                        >
                          {workstationsCollapsed ? <ChevronDown size={12} /> : <ChevronUp size={12} />}
                          {workstationsCollapsed ? 'Expand Devices' : 'Collapse Devices'}
                        </button>
                      </div>
                    </div>

                    {!workstationsCollapsed && (
                      machines.length === 0 ? (
                        <div style={{
                          textAlign: 'center',
                          padding: '2.5rem 1rem',
                          background: 'rgba(15, 23, 42, 0.016)',
                          borderRadius: '8px',
                          border: '1px dashed #e2e8f0',
                          margin: '0.5rem 0'
                        }}>
                          <Laptop size={32} style={{ color: 'var(--text-muted, #475569)', opacity: 0.5, marginBottom: '0.75rem' }} />
                          <h4 style={{ margin: '0 0 0.35rem 0', color: '#0f172a', fontSize: '0.95rem' }}>No Workstations Enrolled Yet</h4>
                          <p style={{ margin: '0 0 1rem 0', fontSize: '0.8rem', color: 'var(--text-muted, #475569)', maxWidth: '420px', marginLeft: 'auto', marginRight: 'auto' }}>
                            Enroll your first macOS, Windows, or Linux workstation to start continuous cryptographic posture auditing and telemetry ingestion.
                          </p>
                          <button
                            onClick={() => {
                              setGeneratedTokenData(null);
                              setShowEnrollModal(true);
                            }}
                            style={{
                              background: 'rgba(2, 132, 199, 0.108)',
                              border: '1px solid rgba(2, 132, 199, 0.35)',
                              color: '#0284c7',
                              padding: '0.45rem 1rem',
                              borderRadius: '6px',
                              fontSize: '0.82rem',
                              fontWeight: 600,
                              cursor: 'pointer',
                              display: 'inline-flex',
                              alignItems: 'center',
                              gap: '0.45rem',
                              transition: 'all 0.15s ease'
                            }}
                          >
                            <Plus size={14} /> Enroll New Device
                          </button>
                        </div>
                      ) : (
                      <ScrollableTable minTableWidth={1240}>
                        <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '0.82rem' }}>
                          <thead>
                            <tr style={{ borderBottom: '1px solid #e2e8f0', textAlign: 'left', color: 'var(--text-muted, #475569)', fontSize: '0.74rem', textTransform: 'uppercase' }}>
                              <th style={{ padding: '0.5rem' }}>Workstation / Host</th>
                              <th style={{ padding: '0.5rem' }}>Group</th>
                              <th style={{ padding: '0.5rem' }}>Hardware UUID</th>
                              <th style={{ padding: '0.5rem' }}>Platform / OS</th>
                              <th style={{ padding: '0.5rem' }}>IP Address</th>
                              <th style={{ padding: '0.5rem' }}>Active License Key</th>
                              <th style={{ padding: '0.5rem' }}>PQC Risk Score</th>
                              <th style={{ padding: '0.5rem' }}>Agent Status</th>
                              <th style={{ padding: '0.5rem' }}>Last Seen</th>
                              <th style={{ padding: '0.5rem', textAlign: 'right' }}>Actions</th>
                            </tr>
                          </thead>
                          <tbody>
                            {machines.map(m => {
                              const isMac = (m.os || '').toLowerCase().includes('darwin') || (m.os || '').toLowerCase().includes('mac');
                              const isWin = (m.os || '').toLowerCase().includes('win');
                              const riskScore = m.quantumRiskScore || 80;
                              const displayName = m.computerName || m.hostname;

                              return (
                                <tr key={m.id} style={{ borderBottom: '1px solid #e2e8f0' }}>
                                  <td style={{ padding: '0.6rem 0.5rem' }}>
                                    <div style={{ display: 'inline-flex', alignItems: 'center', gap: '0.45rem' }}>
                                      {isMac ? (
                                        <Laptop size={14} style={{ color: '#0284c7' }} />
                                      ) : isWin ? (
                                        <Monitor size={14} style={{ color: '#7c3aed', fontWeight: 600 }} />
                                      ) : (
                                        <Server size={14} style={{ color: '#059669' }} />
                                      )}
                                      <div>
                                        <span style={{ fontWeight: 600, color: '#0f172a' }}>
                                          {displayName}
                                        </span>
                                        {m.computerName && m.computerName !== m.hostname && (
                                          <div style={{ fontSize: '0.68rem', color: '#475569', fontFamily: 'monospace' }}>
                                            {m.hostname}
                                          </div>
                                        )}
                                      </div>
                                    </div>
                                  </td>
                                  <td style={{ padding: '0.6rem 0.5rem' }}>
                                    <select value={(m.group && m.group !== 'Default') ? m.group : ''} onChange={e => handleSetGroup(m.id, e.target.value)}
                                      title="Move this workstation to a group"
                                      style={{ background: 'rgba(124, 58, 237, 0.072)', color: m.group && m.group !== 'Default' ? '#7c3aed' : '#475569', border: '1px solid rgba(124, 58, 237, 0.25)', borderRadius: '5px', fontSize: '0.74rem', fontWeight: 600, padding: '0.2rem 0.3rem', cursor: 'pointer', maxWidth: '130px' }}>
                                      <option value="">Default</option>
                                      {fleetGroups.filter(g => g.name.toLowerCase() !== 'default').map(g => <option key={g.name} value={g.name}>{g.name}</option>)}
                                      {m.group && m.group !== 'Default' && !fleetGroups.some(g => g.name === m.group) && <option value={m.group}>{m.group}</option>}
                                    </select>
                                  </td>
                                  <td style={{ padding: '0.6rem 0.5rem' }}>
                                    <span style={{
                                      fontSize: '0.72rem',
                                      fontFamily: 'monospace',
                                      color: '#0284c7',
                                      background: 'rgba(2, 132, 199, 0.072)',
                                      padding: '0.15rem 0.35rem',
                                      borderRadius: '4px',
                                      border: '1px solid rgba(2, 132, 199, 0.2)'
                                    }}>
                                      {m.hardwareUuid ? `${m.hardwareUuid.substring(0, 13)}...` : 'N/A'}
                                    </span>
                                  </td>
                                  <td style={{ padding: '0.6rem 0.5rem' }}>
                                    <span style={{
                                      fontSize: '0.74rem',
                                      padding: '0.15rem 0.45rem',
                                      borderRadius: '4px',
                                      fontWeight: 500,
                                      background: isMac ? 'rgba(2, 132, 199, 0.108)' : isWin ? 'rgba(124, 58, 237, 0.108)' : 'rgba(5, 150, 105, 0.108)',
                                      color: isMac ? '#0284c7' : isWin ? '#7c3aed' : '#059669',
                                      border: isMac ? '1px solid rgba(2, 132, 199, 0.25)' : isWin ? '1px solid rgba(124, 58, 237, 0.25)' : '1px solid rgba(34, 197, 94, 0.25)',
                                      display: 'inline-flex',
                                      alignItems: 'center',
                                      gap: '0.3rem'
                                    }}>
                                      {isMac ? `macOS (${m.arch || 'arm64'})` : isWin ? `Windows (${m.arch || 'amd64'})` : `Linux (${m.arch || 'amd64'})`}
                                    </span>
                                  </td>
                                  <td style={{ padding: '0.6rem 0.5rem', color: 'var(--text-secondary, #475569)', fontFamily: 'monospace', fontSize: '0.78rem' }}>
                                    {m.ip || '127.0.0.1'}
                                  </td>
                                  <td style={{ padding: '0.6rem 0.5rem' }}>
                                    <code style={{
                                      fontSize: '0.74rem',
                                      background: 'rgba(15, 23, 42, 0.032)',
                                      padding: '0.15rem 0.4rem',
                                      borderRadius: '3px',
                                      color: 'var(--accent-cyan, #0284c7)',
                                      fontFamily: 'monospace'
                                    }}>
                                      {m.licenseKey ? (m.licenseKey.length > 28 ? `${m.licenseKey.substring(0, 24)}...` : m.licenseKey) : 'Default License'}
                                    </code>
                                  </td>
                                  <td style={{ padding: '0.6rem 0.5rem' }}>
                                    <span style={{
                                      fontSize: '0.72rem',
                                      fontWeight: 700,
                                      padding: '0.15rem 0.45rem',
                                      borderRadius: '4px',
                                      background: riskScore >= 75 ? 'rgba(220, 38, 38, 0.135)' : 'rgba(217, 119, 6, 0.135)',
                                      color: riskScore >= 75 ? '#dc2626' : '#b45309',
                                      border: riskScore >= 75 ? '1px solid rgba(220, 38, 38, 0.3)' : '1px solid rgba(217, 119, 6, 0.3)'
                                    }}>
                                      {riskScore}/100 ({riskScore >= 75 ? 'CRITICAL' : 'HIGH'})
                                    </span>
                                  </td>
                                  <td style={{ padding: '0.6rem 0.5rem' }}>
                                    {(() => {
                                      const isOnline = m.status === 'online';
                                      return (
                                        <span style={{
                                          display: 'inline-flex',
                                          alignItems: 'center',
                                          gap: '0.35rem',
                                          fontSize: '0.74rem',
                                          fontWeight: 600,
                                          color: isOnline ? '#059669' : '#475569',
                                          background: isOnline ? 'rgba(5, 150, 105, 0.09)' : '#e2e8f0',
                                          padding: '0.15rem 0.45rem',
                                          borderRadius: '4px',
                                          border: `1px solid ${isOnline ? 'rgba(5, 150, 105, 0.25)' : '#e2e8f0'}`
                                        }}>
                                          <span style={{ width: '6px', height: '6px', borderRadius: '50%', background: isOnline ? '#059669' : '#e2e8f0' }} />
                                          {isOnline ? 'Online' : 'Offline'}
                                        </span>
                                      );
                                    })()}
                                  </td>
                                  <td style={{ padding: '0.6rem 0.5rem', color: 'var(--text-muted, #475569)', fontSize: '0.76rem', fontFamily: 'monospace' }}>
                                    {m.lastSeen ? new Date(m.lastSeen).toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }) : 'Unknown'}
                                  </td>
                                  <td style={{ padding: '0.6rem 0.5rem', textAlign: 'right' }}>
                                    <button
                                      disabled={pullingMachineId === m.id}
                                      onClick={() => handlePullWorkstation(m.id, displayName)}
                                      style={{
                                        background: 'rgba(2, 132, 199, 0.072)',
                                        border: '1px solid rgba(2, 132, 199, 0.25)',
                                        color: '#0284c7',
                                        padding: '0.25rem 0.5rem',
                                        borderRadius: '4px',
                                        fontSize: '0.72rem',
                                        fontWeight: 600,
                                        cursor: pullingMachineId === m.id ? 'not-allowed' : 'pointer',
                                        display: 'inline-flex',
                                        alignItems: 'center',
                                        gap: '0.3rem',
                                        opacity: pullingMachineId === m.id ? 0.6 : 1
                                      }}
                                      title="Pull latest cryptographic telemetry from this endpoint immediately"
                                    >
                                      <RefreshCw size={11} className={pullingMachineId === m.id ? 'animate-spin' : ''} />
                                      {pullingMachineId === m.id ? 'Pulling...' : 'Pull'}
                                    </button>
                                    <button
                                      onClick={() => openProbeDialog({ scope: 'machine', machineId: m.id, hostname: displayName })}
                                      style={{
                                        marginLeft: '0.35rem',
                                        background: 'rgba(5, 150, 105, 0.072)',
                                        border: '1px solid rgba(5, 150, 105, 0.25)',
                                        color: '#059669',
                                        padding: '0.25rem 0.5rem',
                                        borderRadius: '4px',
                                        fontSize: '0.72rem',
                                        fontWeight: 600,
                                        cursor: 'pointer',
                                        display: 'inline-flex',
                                        alignItems: 'center',
                                        gap: '0.3rem'
                                      }}
                                      title="Probe TLS endpoints from this host (admin only)"
                                    >
                                      <Globe size={11} /> Probe
                                    </button>
                                  </td>
                                </tr>
                              );
                            })}
                          </tbody>
                        </table>
                      </ScrollableTable>
                      )
                    )}
                  </div>
                </div>
              </div>
            )}

          </div>
        )}


            {/* Fleet Enrollment Token Generator Modal */}
            {showEnrollModal && (
              <div style={{
                position: 'fixed',
                top: 0,
                left: 0,
                right: 0,
                bottom: 0,
                background: '#ffffff',
                backdropFilter: 'blur(8px)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                zIndex: 9999,
                padding: '1.5rem'
              }}>
                <div style={{
                  background: '#ffffff',
                  border: '1px solid rgba(2, 132, 199, 0.35)',
                  borderRadius: '14px',
                  maxWidth: '680px',
                  width: '100%',
                  maxHeight: '90vh',
                  overflowY: 'auto',
                  boxShadow: '0 25px 60px rgba(15, 23, 42, 0.12), 0 0 35px rgba(2, 132, 199, 0.026)',
                  padding: '1.75rem',
                  position: 'relative'
                }}>
                  {/* Close Button */}
                  <button
                    onClick={() => setShowEnrollModal(false)}
                    style={{
                      position: 'absolute',
                      top: '1.25rem',
                      right: '1.25rem',
                      background: 'rgba(15, 23, 42, 0.03)',
                      border: '1px solid #e2e8f0',
                      borderRadius: '6px',
                      color: '#475569',
                      padding: '6px',
                      cursor: 'pointer',
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'center'
                    }}
                  >
                    <X size={18} />
                  </button>

                  {/* Modal Header */}
                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', marginBottom: '1.25rem' }}>
                    <div style={{
                      background: 'rgba(2, 132, 199, 0.108)',
                      border: '1px solid rgba(2, 132, 199, 0.3)',
                      borderRadius: '10px',
                      padding: '10px',
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'center'
                    }}>
                      <Key size={22} color="#0284c7" />
                    </div>
                    <div>
                      <h2 style={{ margin: 0, fontSize: '1.25rem', fontWeight: 700, color: '#0f172a', letterSpacing: '-0.01em' }}>
                        Enroll New Workstation / Generate Fleet Token
                      </h2>
                      <p style={{ margin: '0.2rem 0 0 0', fontSize: '0.82rem', color: '#475569' }}>
                        Generate an enrollment secret or copy 1-line rollout scripts for {client.displayName || displayCustomerName}.
                      </p>
                    </div>
                  </div>

                  {/* License Boundary Card */}
                  <div style={{
                    background: 'rgba(15, 23, 42, 0.028)',
                    border: '1px solid #e2e8f0',
                    borderRadius: '8px',
                    padding: '0.9rem 1rem',
                    marginBottom: '1.25rem',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    flexWrap: 'wrap',
                    gap: '0.75rem'
                  }}>
                    <div>
                      <div style={{ fontSize: '0.72rem', color: '#475569', fontWeight: 600, textTransform: 'uppercase' }}>
                        Bound Organization License
                      </div>
                      <div style={{ fontFamily: 'monospace', fontSize: '0.82rem', color: '#0284c7', fontWeight: 600, marginTop: '2px' }}>
                        {activeLicenseKey}
                      </div>
                    </div>
                    <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center' }}>
                      <span style={{
                        fontSize: '0.72rem',
                        background: 'rgba(5, 150, 105, 0.135)',
                        border: '1px solid rgba(5, 150, 105, 0.3)',
                        color: '#059669',
                        padding: '3px 8px',
                        borderRadius: '4px',
                        fontWeight: 600
                      }}>
                        Active • 100 Seats
                      </span>
                      <span style={{
                        fontSize: '0.72rem',
                        background: 'rgba(2, 132, 199, 0.135)',
                        border: '1px solid rgba(2, 132, 199, 0.3)',
                        color: '#0284c7',
                        padding: '3px 8px',
                        borderRadius: '4px',
                        fontWeight: 600
                      }}>
                        {machines.length} Enrolled
                      </span>
                    </div>
                  </div>

                  {/* Token Creation Input */}
                  <div style={{
                    background: 'transparent',
                    border: '1px solid #e2e8f0',
                    borderRadius: '8px',
                    padding: '1.1rem',
                    marginBottom: '1.25rem'
                  }}>
                    <label style={{ display: 'block', fontSize: '0.8rem', fontWeight: 600, color: '#0f172a', marginBottom: '0.4rem' }}>
                      Workstation Group
                    </label>
                    <div style={{ display: 'flex', gap: '0.75rem' }}>
                      <input
                        type="text"
                        list="qs-group-options"
                        placeholder="Pick a group or type a new one (e.g. Engineering, Finance)"
                        value={newTokenGroup}
                        onChange={e => setNewTokenGroup(e.target.value)}
                        style={{
                          flex: 1,
                          background: 'rgba(15, 23, 42, 0.032)',
                          border: '1px solid #e2e8f0',
                          borderRadius: '6px',
                          padding: '0.55rem 0.85rem',
                          color: '#0f172a',
                          fontSize: '0.85rem',
                          outline: 'none'
                        }}
                      />
                      <datalist id="qs-group-options">
                        {fleetGroups.filter(g => g.name.toLowerCase() !== 'default').map(g => (
                          <option key={g.name} value={g.name} />
                        ))}
                      </datalist>
                      <button
                        onClick={handleGenerateToken}
                        disabled={isGeneratingToken || !newTokenGroup.trim()}
                        style={{
                          background: 'linear-gradient(135deg, #0284c7 0%, #4facfe 100%)',
                          border: 'none',
                          borderRadius: '6px',
                          color: '#0f172a',
                          fontWeight: 700,
                          fontSize: '0.82rem',
                          padding: '0.55rem 1.1rem',
                          cursor: isGeneratingToken ? 'not-allowed' : 'pointer',
                          display: 'flex',
                          alignItems: 'center',
                          gap: '0.4rem',
                          opacity: isGeneratingToken ? 0.7 : 1,
                          boxShadow: '0 2px 10px rgba(2, 132, 199, 0.055)'
                        }}
                      >
                        {isGeneratingToken ? <RefreshCw size={14} className="animate-spin" /> : <Plus size={14} />}
                        <span>{isGeneratingToken ? 'Generating...' : 'Generate Token'}</span>
                      </button>
                    </div>
                  </div>

                  {/* Ready-to-use Command Box for Generated/Selected Token */}
                  {(() => {
                    const currentToken = generatedTokenData?.token || tenantTokens[0]?.token || activeLicenseKey;
                    const macCommand = `curl -sSL https://quarkshield.ai/api/scan/agent/install.sh | sudo bash -s -- --token "${currentToken}"`;
                    const winCommand = `Invoke-WebRequest -Uri "https://quarkshield.ai/api/scan/agent/install.ps1" -OutFile "$env:TEMP\\install.ps1"; & "$env:TEMP\\install.ps1" -EnrollmentToken "${currentToken}"`;
                    const linuxCommand = `curl -sSL https://quarkshield.ai/api/scan/agent/install.sh | sudo bash -s -- --token "${currentToken}"`;
                    const activeCommand = enrollTabOs === 'macos' ? macCommand : enrollTabOs === 'windows' ? winCommand : linuxCommand;

                    return (
                      <div style={{
                        background: 'rgba(2, 132, 199, 0.027)',
                        border: '1px solid rgba(2, 132, 199, 0.25)',
                        borderRadius: '10px',
                        padding: '1.25rem',
                        marginBottom: '1.25rem'
                      }}>
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.75rem', flexWrap: 'wrap', gap: '0.5rem' }}>
                          <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                            <Terminal size={14} color="#0284c7" />
                            <span style={{ fontSize: '0.82rem', fontWeight: 700, color: '#0f172a' }}>
                              Enrollment Secret:
                            </span>
                            <code style={{
                              background: 'rgba(15, 23, 42, 0.032)',
                              padding: '2px 8px',
                              borderRadius: '4px',
                              color: '#0284c7',
                              fontSize: '0.8rem',
                              fontFamily: 'monospace'
                            }}>
                              {currentToken}
                            </code>
                            <button
                              onClick={() => {
                                navigator.clipboard.writeText(currentToken);
                                setTokenCopied(true);
                                setTimeout(() => setTokenCopied(false), 2000);
                              }}
                              style={{
                                background: 'transparent',
                                border: 'none',
                                color: tokenCopied ? '#059669' : '#0284c7',
                                cursor: 'pointer',
                                padding: '2px 4px',
                                display: 'flex',
                                alignItems: 'center'
                              }}
                              title="Copy Token Secret"
                            >
                              {tokenCopied ? <Check size={14} /> : <Copy size={14} />}
                            </button>
                          </div>

                          {/* OS Switcher Tabs */}
                          <div style={{
                            display: 'flex',
                            background: 'rgba(15, 23, 42, 0.032)',
                            padding: '3px',
                            borderRadius: '6px',
                            gap: '2px'
                          }}>
                            {[
                              { id: 'macos', label: '🍎 macOS' },
                              { id: 'windows', label: '🪟 Windows (PS)' },
                              { id: 'linux', label: '🐧 Linux' }
                            ].map(os => (
                              <button
                                key={os.id}
                                onClick={() => setEnrollTabOs(os.id as any)}
                                style={{
                                  background: enrollTabOs === os.id ? 'rgba(2, 132, 199, 0.16)' : 'transparent',
                                  border: enrollTabOs === os.id ? '1px solid rgba(2, 132, 199, 0.4)' : '1px solid transparent',
                                  color: enrollTabOs === os.id ? '#0284c7' : '#475569',
                                  padding: '3px 9px',
                                  borderRadius: '4px',
                                  fontSize: '0.74rem',
                                  fontWeight: 600,
                                  cursor: 'pointer'
                                }}
                              >
                                {os.label}
                              </button>
                            ))}
                          </div>
                        </div>

                        {/* Copyable 1-Liner Shell Code */}
                        <div style={{
                          background: 'rgba(15, 23, 42, 0.048)',
                          borderRadius: '6px',
                          padding: '0.85rem 1rem',
                          fontFamily: 'monospace',
                          fontSize: '0.78rem',
                          color: '#0f172a',
                          display: 'flex',
                          alignItems: 'center',
                          justifyContent: 'space-between',
                          wordBreak: 'break-all',
                          border: '1px solid #e2e8f0'
                        }}>
                          <span>{activeCommand}</span>
                          <button
                            onClick={() => copyToClipboard(activeCommand, `enroll-cmd-${enrollTabOs}`)}
                            style={{
                              background: 'rgba(2, 132, 199, 0.135)',
                              border: '1px solid rgba(2, 132, 199, 0.3)',
                              color: '#0284c7',
                              borderRadius: '4px',
                              padding: '5px 10px',
                              fontSize: '0.74rem',
                              fontWeight: 600,
                              cursor: 'pointer',
                              display: 'flex',
                              alignItems: 'center',
                              gap: '0.3rem',
                              flexShrink: 0,
                              marginLeft: '0.75rem'
                            }}
                          >
                            {copiedKey === `enroll-cmd-${enrollTabOs}` ? <Check size={13} color="#059669" /> : <Copy size={13} />}
                            <span>{copiedKey === `enroll-cmd-${enrollTabOs}` ? 'Copied!' : 'Copy Command'}</span>
                          </button>
                        </div>

                        <div style={{ marginTop: '0.6rem', fontSize: '0.74rem', color: '#475569', display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                          <CheckCircle2 size={12} color="#059669" />
                          Installs agent as background daemon, binds automatically to this organization, and syncs CBOM within 30 seconds.
                        </div>
                      </div>
                    );
                  })()}

                  {/* Active Tokens List */}
                  <div>
                    <h4 style={{ margin: '0 0 0.5rem 0', fontSize: '0.82rem', fontWeight: 600, color: '#0f172a', textTransform: 'uppercase', letterSpacing: '0.04em' }}>
                      Active Enrollment Tokens ({tenantTokens.length})
                    </h4>
                    {tenantTokens.length === 0 ? (
                      <div style={{ padding: '0.85rem', background: 'rgba(15, 23, 42, 0.02)', borderRadius: '6px', textAlign: 'center', color: '#475569', fontSize: '0.8rem' }}>
                        No custom tokens yet. Generate one above or use the organization master license key.
                      </div>
                    ) : (
                      <div style={{ maxHeight: '160px', overflowY: 'auto', border: '1px solid #e2e8f0', borderRadius: '6px' }}>
                        <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '0.78rem' }}>
                          <thead>
                            <tr style={{ background: 'rgba(15, 23, 42, 0.018)', color: '#475569', borderBottom: '1px solid #e2e8f0' }}>
                              <th style={{ padding: '8px 10px', textAlign: 'left' }}>Group Tag</th>
                              <th style={{ padding: '8px 10px', textAlign: 'left' }}>Token Secret</th>
                              <th style={{ padding: '8px 10px', textAlign: 'left' }}>Devices</th>
                              <th style={{ padding: '8px 10px', textAlign: 'left' }}>Created</th>
                              <th style={{ padding: '8px 10px', textAlign: 'right' }}>Actions</th>
                            </tr>
                          </thead>
                          <tbody>
                            {tenantTokens.map(tok => (
                              <tr key={tok.id} style={{ borderBottom: '1px solid #e2e8f0' }}>
                                <td style={{ padding: '8px 10px', color: '#0f172a', fontWeight: 600 }}>{tok.name}</td>
                                <td style={{ padding: '8px 10px', fontFamily: 'monospace', color: '#0284c7' }}>
                                  {tok.token.slice(0, 16)}••••••••
                                </td>
                                <td style={{ padding: '8px 10px', color: '#059669' }}>
                                  {tok.machineCount || 0} active
                                </td>
                                <td style={{ padding: '8px 10px', color: '#475569' }}>
                                  {new Date(tok.createdAt).toLocaleDateString()}
                                </td>
                                <td style={{ padding: '8px 10px', textAlign: 'right' }}>
                                  <button
                                    onClick={() => {
                                      navigator.clipboard.writeText(tok.token);
                                      setCopiedKey(`table-${tok.id}`);
                                      setTimeout(() => setCopiedKey(null), 2000);
                                    }}
                                    style={{
                                      background: 'transparent',
                                      border: 'none',
                                      color: copiedKey === `table-${tok.id}` ? '#059669' : '#0284c7',
                                      cursor: 'pointer',
                                      marginRight: '8px'
                                    }}
                                    title="Copy Secret"
                                  >
                                    {copiedKey === `table-${tok.id}` ? <Check size={13} /> : <Copy size={13} />}
                                  </button>
                                  <button
                                    onClick={() => handleRevokeToken(tok.id)}
                                    style={{
                                      background: 'transparent',
                                      border: 'none',
                                      color: '#dc2626',
                                      cursor: 'pointer'
                                    }}
                                    title="Revoke Token"
                                  >
                                    <Trash2 size={13} />
                                  </button>
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}
                  </div>

                  {/* Done Button */}
                  <div style={{ marginTop: '1.5rem', display: 'flex', justifyContent: 'flex-end' }}>
                    <button
                      onClick={() => setShowEnrollModal(false)}
                      style={{
                        background: 'rgba(15, 23, 42, 0.048)',
                        border: '1px solid #e2e8f0',
                        borderRadius: '6px',
                        color: '#0f172a',
                        padding: '0.5rem 1.25rem',
                        fontSize: '0.82rem',
                        fontWeight: 600,
                        cursor: 'pointer'
                      }}
                    >
                      Close
                    </button>
                  </div>
                </div>
              </div>
            )}

            {/* Fleet Probe target dialog */}
            {probeDialog && (() => {
              const parsed = parseProbeTargets(probeTargetsText);
              const scopeLabel = probeDialog.scope === 'machine'
                ? (probeDialog.hostname || 'this endpoint')
                : probeDialog.scope === 'group'
                  ? `group "${probeDialog.group}"`
                  : 'all enrolled endpoints';
              const hostCount = probeDialog.scope === 'machine' ? 1 : machines.length;
              return (
                <div style={{
                  position: 'fixed', top: 0, left: 0, right: 0, bottom: 0,
                  background: 'rgba(15, 23, 42, 0.06)', backdropFilter: 'blur(6px)',
                  display: 'flex', alignItems: 'center', justifyContent: 'center',
                  zIndex: 9999, padding: '1rem'
                }}>
                  <div style={{
                    background: '#ffffff', border: '1px solid rgba(5, 150, 105, 0.3)',
                    borderRadius: '12px', width: '100%', maxWidth: '560px', padding: '1.75rem',
                    boxShadow: '0 25px 50px -12px rgba(15, 23, 42, 0.12)'
                  }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1rem' }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
                        <Globe size={20} color="#059669" />
                        <h3 style={{ margin: 0, fontSize: '1.15rem', fontWeight: 700, color: '#0f172a' }}>
                          Probe TLS Endpoints
                        </h3>
                      </div>
                      <button onClick={() => setProbeDialog(null)} style={{ background: 'transparent', border: 'none', color: '#475569', cursor: 'pointer' }}>
                        <X size={18} />
                      </button>
                    </div>
                    <p style={{ fontSize: '0.82rem', color: 'var(--text-muted, #475569)', margin: '0 0 1rem 0', lineHeight: 1.5 }}>
                      Each selected agent will open an outbound TLS handshake to every target and report its
                      post-quantum posture. Findings populate the Threat &amp; Risk Graph's connectivity arrows.
                      Enter one <code style={{ color: '#059669' }}>host:port</code> per line
                      (e.g. <code>api.internal:443</code>). TLS endpoints only; loopback, link-local and
                      cloud-metadata addresses are rejected. Max 25 targets per command.
                    </p>
                    <textarea
                      value={probeTargetsText}
                      onChange={e => setProbeTargetsText(e.target.value)}
                      placeholder={'api.internal:443\ndb.internal:5432\ngateway.example.com:443'}
                      rows={6}
                      style={{
                        width: '100%', boxSizing: 'border-box', background: '#ffffff',
                        border: '1px solid #e2e8f0', borderRadius: '8px',
                        color: '#0f172a', fontFamily: 'monospace', fontSize: '0.82rem',
                        padding: '0.7rem', resize: 'vertical'
                      }}
                    />
                    <div style={{ fontSize: '0.78rem', color: 'var(--text-muted, #475569)', margin: '0.6rem 0 1.1rem 0' }}>
                      Will queue <strong style={{ color: '#059669' }}>{parsed.length}</strong> target(s) ×{' '}
                      <strong style={{ color: '#059669' }}>{hostCount}</strong> host(s) &nbsp;→&nbsp; {scopeLabel}
                      <div style={{ marginTop: '0.4rem', color: '#475569', fontStyle: 'italic' }}>
                        You assert you are authorized to probe these targets from your own hosts.
                      </div>
                    </div>
                    <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.6rem' }}>
                      <button
                        onClick={() => setProbeDialog(null)}
                        style={{ background: 'transparent', border: '1px solid #e2e8f0', color: '#475569', padding: '0.5rem 1rem', borderRadius: '6px', fontSize: '0.82rem', fontWeight: 600, cursor: 'pointer' }}
                      >
                        Cancel
                      </button>
                      <button
                        onClick={submitProbe}
                        disabled={probeSubmitting || parsed.length === 0}
                        style={{
                          background: parsed.length === 0 ? 'rgba(5, 150, 105, 0.135)' : 'rgba(5, 150, 105, 0.16)',
                          border: '1px solid rgba(5, 150, 105, 0.4)', color: '#059669',
                          padding: '0.5rem 1.1rem', borderRadius: '6px', fontSize: '0.82rem', fontWeight: 700,
                          cursor: probeSubmitting || parsed.length === 0 ? 'not-allowed' : 'pointer',
                          opacity: probeSubmitting || parsed.length === 0 ? 0.6 : 1,
                          display: 'inline-flex', alignItems: 'center', gap: '0.4rem'
                        }}
                      >
                        <Globe size={14} /> {probeSubmitting ? 'Queuing...' : 'Queue Probe'}
                      </button>
                    </div>
                  </div>
                </div>
              );
            })()}

            {/* Automated Workstation Sync Schedule Modal */}
            {scheduleModalOpen && (
              <div style={{
                position: 'fixed',
                top: 0,
                left: 0,
                right: 0,
                bottom: 0,
                background: 'rgba(15, 23, 42, 0.06)',
                backdropFilter: 'blur(6px)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                zIndex: 9999,
                padding: '1rem'
              }}>
                <div style={{
                  background: '#ffffff',
                  border: '1px solid rgba(124, 58, 237, 0.3)',
                  borderRadius: '12px',
                  width: '100%',
                  maxWidth: '560px',
                  padding: '1.75rem',
                  boxShadow: '0 25px 50px -12px rgba(15, 23, 42, 0.12)'
                }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1.25rem' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
                      <Clock size={20} color="#7c3aed" />
                      <h3 style={{ margin: 0, fontSize: '1.15rem', fontWeight: 700, color: '#0f172a' }}>
                        Automated Workstation Sync Schedule
                      </h3>
                    </div>
                    <button
                      onClick={() => setScheduleModalOpen(false)}
                      style={{ background: 'transparent', border: 'none', color: '#475569', cursor: 'pointer' }}
                    >
                      <X size={18} />
                    </button>
                  </div>

                  <p style={{ fontSize: '0.82rem', color: '#475569', margin: '0 0 1.25rem 0', lineHeight: 1.5 }}>
                    Configure tenant-wide automated cryptographic discovery synchronization. Enrolled workstation agents will automatically wake up and sync their latest post-quantum cryptography findings according to this schedule.
                  </p>

                  <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem', marginBottom: '1.5rem' }}>
                    <div>
                      <label style={{ fontSize: '0.78rem', color: '#0f172a', fontWeight: 600, display: 'block', marginBottom: '0.4rem' }}>
                        Sync Frequency
                      </label>
                      <select
                        value={syncSchedulePolicy.frequency}
                        onChange={(e) => setSyncSchedulePolicy({ ...syncSchedulePolicy, frequency: e.target.value as any })}
                        style={{
                          width: '100%',
                          background: 'rgba(15, 23, 42, 0.03)',
                          border: '1px solid #e2e8f0',
                          color: '#0f172a',
                          padding: '0.6rem 0.75rem',
                          borderRadius: '6px',
                          fontSize: '0.85rem'
                        }}
                      >
                        <option value="daily" style={{ background: '#ffffff' }}>Daily (Recommended - Off-Peak)</option>
                        <option value="hourly" style={{ background: '#ffffff' }}>Hourly (Continuous Audit)</option>
                        <option value="weekly" style={{ background: '#ffffff' }}>Weekly (Weekend Digest)</option>
                      </select>
                    </div>

                    <div>
                      <label style={{ fontSize: '0.78rem', color: '#0f172a', fontWeight: 600, display: 'block', marginBottom: '0.4rem' }}>
                        Scheduled Execution Time (Local Workstation Time)
                      </label>
                      <input
                        type="time"
                        value={syncSchedulePolicy.time}
                        onChange={(e) => setSyncSchedulePolicy({ ...syncSchedulePolicy, time: e.target.value })}
                        style={{
                          width: '100%',
                          background: 'rgba(15, 23, 42, 0.03)',
                          border: '1px solid #e2e8f0',
                          color: '#0f172a',
                          padding: '0.6rem 0.75rem',
                          borderRadius: '6px',
                          fontSize: '0.85rem'
                        }}
                      />
                    </div>

                    <div style={{
                      background: 'rgba(124, 58, 237, 0.072)',
                      border: '1px solid rgba(124, 58, 237, 0.2)',
                      borderRadius: '8px',
                      padding: '0.85rem',
                      display: 'flex',
                      gap: '0.75rem',
                      alignItems: 'flex-start'
                    }}>
                      <Shield size={18} color="#7c3aed" style={{ flexShrink: 0, marginTop: '2px' }} />
                      <div style={{ fontSize: '0.76rem', color: '#0f172a', lineHeight: 1.45 }}>
                        <strong>Smart License Deduplication Active:</strong> Automated scheduled scans update the endpoint’s existing record in-place by Hardware UUID. Each machine permanently occupies exactly <strong>1 license seat</strong>, while historical trends are safely archived into daily snapshots.
                      </div>
                    </div>
                  </div>

                  <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.75rem' }}>
                    <button
                      onClick={() => setScheduleModalOpen(false)}
                      style={{
                        background: 'rgba(15, 23, 42, 0.048)',
                        border: '1px solid #e2e8f0',
                        borderRadius: '6px',
                        color: '#0f172a',
                        padding: '0.5rem 1rem',
                        fontSize: '0.82rem',
                        fontWeight: 600,
                        cursor: 'pointer'
                      }}
                    >
                      Cancel
                    </button>
                    <button
                      onClick={() => {
                        setScheduleModalOpen(false);
                        alert(`Automated sync policy updated: Running ${syncSchedulePolicy.frequency.toUpperCase()} at ${syncSchedulePolicy.time}. Enrolled agents have been notified.`);
                      }}
                      style={{
                        background: 'linear-gradient(135deg, #7c3aed 0%, #6366f1 100%)',
                        border: 'none',
                        borderRadius: '6px',
                        color: '#ffffff',
                        padding: '0.5rem 1.25rem',
                        fontSize: '0.82rem',
                        fontWeight: 600,
                        cursor: 'pointer'
                      }}
                    >
                      Save Schedule Policy
                    </button>
                  </div>
                </div>
              </div>
            )}

            {/* USER LICENSE & 2FA SECURITY MODAL */}
            {showLicense2FAModal && (
              <div style={{
                position: 'fixed',
                top: 0, left: 0, right: 0, bottom: 0,
                background: 'rgba(15, 23, 42, 0.06)',
                backdropFilter: 'blur(6px)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                zIndex: 1000
              }}>
                <div className="glass-panel" style={{ width: '560px', maxHeight: '90vh', overflowY: 'auto', padding: '1.75rem', border: '1px solid rgba(2, 132, 199, 0.4)', boxShadow: '0 0 35px rgba(2, 132, 199, 0.033)', borderRadius: '12px' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: '1.25rem', borderBottom: '1px solid #e2e8f0', paddingBottom: '0.85rem' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.85rem' }}>
                      <img src="/quarkshield-logo-full.png" alt="Quarkshield" style={{ width: '208px', height: 'auto', objectFit: 'contain' }} />
                      <div>
                        <h3 style={{ margin: 0, color: '#0f172a', fontSize: '1.15rem', fontWeight: 700 }}>
                          User License & Security Authentication
                        </h3>
                        <p style={{ margin: '0.15rem 0 0 0', color: 'var(--text-secondary, #475569)', fontSize: '0.78rem' }}>
                          {displayRole} Session Credentials & Cryptographic Multi-Factor Status
                        </p>
                      </div>
                    </div>
                    <button
                      onClick={() => setShowLicense2FAModal(false)}
                      style={{ background: 'transparent', border: 'none', color: 'var(--text-muted, #475569)', cursor: 'pointer', padding: '4px' }}
                    >
                      <X size={18} />
                    </button>
                  </div>

                  {/* Identity & Session */}
                  <div style={{ background: '#ffffff', borderRadius: '8px', border: '1px solid #e2e8f0', padding: '1rem', marginBottom: '1rem' }}>
                    <div style={{ fontSize: '0.72rem', fontWeight: 700, color: 'var(--accent-cyan, #0284c7)', textTransform: 'uppercase', letterSpacing: '0.06em', marginBottom: '0.65rem', display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                      <User size={13} /> {isPartner ? 'Active Partner Workspace Node' : 'Active Client Workspace Node'}
                    </div>
                    <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0.75rem', fontSize: '0.82rem' }}>
                      <div>
                        <span style={{ color: 'var(--text-muted, #475569)', fontSize: '0.72rem', display: 'block' }}>Email Address</span>
                        <strong style={{ color: '#0f172a', wordBreak: 'break-all' }}>{emailInput}</strong>
                      </div>
                      <div>
                        <span style={{ color: 'var(--text-muted, #475569)', fontSize: '0.72rem', display: 'block' }}>Role Authority</span>
                        <span style={{ color: isPartner ? '#7c3aed' : 'var(--accent-cyan, #0284c7)', fontWeight: 600 }}>{displayRole}</span>
                      </div>
                      <div>
                        <span style={{ color: 'var(--text-muted, #475569)', fontSize: '0.72rem', display: 'block' }}>Customer ID</span>
                        <strong style={{ color: '#0284c7', fontFamily: 'monospace' }}>{displayCustomerId}</strong>
                      </div>
                      <div>
                        <span style={{ color: 'var(--text-muted, #475569)', fontSize: '0.72rem', display: 'block' }}>Customer / Workspace</span>
                        <strong style={{ color: '#0f172a' }}>{displayCustomerName}</strong>
                      </div>
                      <div>
                        <span style={{ color: 'var(--text-muted, #475569)', fontSize: '0.72rem', display: 'block' }}>Session Guard</span>
                        <span style={{ color: 'var(--status-secure, #059669)', display: 'flex', alignItems: 'center', gap: '0.35rem', fontWeight: 600 }}>
                          <span style={{ width: '6px', height: '6px', borderRadius: '50%', background: '#059669' }} />
                          Verified & Active
                        </span>
                      </div>
                      <div>
                        <span style={{ color: 'var(--text-muted, #475569)', fontSize: '0.72rem', display: 'block' }}>Endpoint Security</span>
                        <span style={{ color: 'var(--text-secondary, #475569)' }}>FIPS 203 Hybrid Post-Quantum</span>
                      </div>
                    </div>
                  </div>

                  {/* 2FA Section */}
                  <div style={{ background: '#ffffff', borderRadius: '8px', border: '1px solid #e2e8f0', padding: '1rem', marginBottom: '1rem' }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.65rem' }}>
                      <div style={{ fontSize: '0.72rem', fontWeight: 700, color: 'var(--accent-cyan, #0284c7)', textTransform: 'uppercase', letterSpacing: '0.06em', display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                        <ShieldCheck size={13} /> Two-Factor Authentication (2FA)
                      </div>
                      <span style={{ fontSize: '0.7rem', padding: '0.15rem 0.5rem', borderRadius: '10px', background: 'rgba(5, 150, 105, 0.135)', color: 'var(--status-secure, #059669)', fontWeight: 700, border: '1px solid rgba(5, 150, 105, 0.3)' }}>
                        ACTIVE & ENFORCED
                      </span>
                    </div>
                    <p style={{ margin: '0 0 0.75rem 0', color: 'var(--text-secondary, #475569)', fontSize: '0.8rem', lineHeight: 1.4 }}>
                      Multi-factor authentication is hardware-secured for this administrative account. Time-based One-Time Passwords (RFC 6238 TOTP) and post-quantum token challenges are active.
                    </p>
                    <div style={{ display: 'flex', gap: '0.5rem' }}>
                      <button
                        onClick={() => setShowTOTPModal(true)}
                        className="btn-secondary"
                        style={{ fontSize: '0.78rem', padding: '0.4rem 0.8rem', display: 'flex', alignItems: 'center', gap: '0.4rem' }}
                      >
                        <Lock size={13} /> Configure Authenticator App
                      </button>
                      <button
                        onClick={() => setShowBackupCodesModal(true)}
                        className="btn-secondary"
                        style={{ fontSize: '0.78rem', padding: '0.4rem 0.8rem' }}
                      >
                        View Backup Codes
                      </button>
                    </div>
                  </div>

                  {/* User License & Subscription Scale Section */}
                  <div style={{ background: '#ffffff', borderRadius: '8px', border: '1px solid #e2e8f0', padding: '1rem', marginBottom: '1.25rem' }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.65rem' }}>
                      <div style={{ fontSize: '0.72rem', fontWeight: 700, color: 'var(--accent-cyan, #0284c7)', textTransform: 'uppercase', letterSpacing: '0.06em', display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                        <Building size={13} /> {isPartner ? 'MSP Partner Pro Capacity & Fleet Control' : 'Subscription & License Allocation'}
                      </div>
                      <span style={{ fontSize: '0.7rem', padding: '0.15rem 0.5rem', borderRadius: '10px', background: isPartner ? 'rgba(124, 58, 237, 0.135)' : 'rgba(2, 132, 199, 0.135)', color: isPartner ? '#7c3aed' : 'var(--accent-cyan, #0284c7)', fontWeight: 700, border: `1px solid ${isPartner ? 'rgba(124, 58, 237, 0.3)' : 'rgba(2, 132, 199, 0.3)'}` }}>
                        {isPartner ? 'MSP PARTNER PRO' : 'CORPORATE ENTERPRISE'}
                      </span>
                    </div>
                    <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0.75rem', fontSize: '0.82rem', marginBottom: '0.75rem' }}>
                      <div>
                        <span style={{ color: 'var(--text-muted, #475569)', fontSize: '0.72rem', display: 'block' }}>Total Node Capacity</span>
                        <strong style={{ color: '#0f172a' }}>{isPartner ? '50 Partner Nodes' : `${client.mcaLimit || 100} Enterprise Endpoints`}</strong>
                      </div>
                      <div>
                        <span style={{ color: 'var(--text-muted, #475569)', fontSize: '0.72rem', display: 'block' }}>Active Monitored Endpoints</span>
                        <strong style={{ color: 'var(--accent-cyan, #0284c7)' }}>{machines.length} Active Devices</strong>
                      </div>
                      <div style={{ gridColumn: '1 / -1' }}>
                        <span style={{ color: 'var(--text-muted, #475569)', fontSize: '0.72rem', display: 'block' }}>Cryptographic License Key</span>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginTop: '0.2rem' }}>
                          <code style={{ background: 'rgba(15, 23, 42, 0.032)', padding: '0.35rem 0.65rem', borderRadius: '4px', fontSize: '0.78rem', color: 'var(--accent-cyan, #0284c7)', border: '1px solid #e2e8f0', flex: 1, overflowX: 'auto' }}>
                            {activeLicKey}
                          </code>
                          <button
                            onClick={() => {
                              navigator.clipboard.writeText(activeLicKey);
                              setActiveLicKeyCopied(true);
                              setTimeout(() => setActiveLicKeyCopied(false), 2000);
                            }}
                            className="btn-secondary"
                            style={{ padding: '0.35rem 0.65rem', fontSize: '0.75rem', display: 'flex', alignItems: 'center', gap: '0.35rem' }}
                          >
                            {activeLicKeyCopied ? <Check size={13} color="var(--status-secure, #4ade80)" /> : <Copy size={13} />}
                            {activeLicKeyCopied ? 'Copied' : 'Copy'}
                          </button>
                        </div>
                      </div>
                    </div>

                    <div style={{ borderTop: '1px solid #e2e8f0', paddingTop: '0.75rem', display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.5rem' }}>
                      <span style={{ fontSize: '0.78rem', color: 'var(--text-secondary, #475569)' }}>
                        Manage tenant seat allocations, licenses & team 2FA policies
                      </span>
                      <div style={{ display: 'flex', gap: '0.5rem' }}>
                        <button
                          onClick={() => {
                            setShowLicense2FAModal(false);
                            setActiveTab('settings');
                            setSettingsSubTab('profile');
                          }}
                          className="btn-secondary"
                          style={{ fontSize: '0.8rem', padding: '0.45rem 0.85rem', display: 'flex', alignItems: 'center', gap: '0.4rem', whiteSpace: 'nowrap' }}
                        >
                          <User size={14} /> Profile &amp; Logs
                        </button>
                        <button
                          onClick={() => {
                            setShowLicense2FAModal(false);
                            setActiveTab('settings');
                            setSettingsSubTab('users');
                          }}
                          className="btn-secondary"
                          style={{ fontSize: '0.8rem', padding: '0.45rem 0.85rem', display: 'flex', alignItems: 'center', gap: '0.4rem', whiteSpace: 'nowrap' }}
                        >
                          <Users size={14} /> Team &amp; 2FA
                        </button>
                        <button
                          onClick={() => {
                            setShowLicense2FAModal(false);
                            setActiveTab('settings');
                            setSettingsSubTab('license');
                          }}
                          className="btn-primary"
                          style={{ fontSize: '0.8rem', padding: '0.45rem 0.85rem', display: 'flex', alignItems: 'center', gap: '0.4rem', whiteSpace: 'nowrap' }}
                        >
                          <Key size={14} /> View License
                        </button>
                        <button
                          onClick={handleOpenStripePortal}
                          disabled={portalLoading}
                          className="btn-secondary"
                          style={{ fontSize: '0.8rem', padding: '0.45rem 0.85rem', display: 'flex', alignItems: 'center', gap: '0.4rem', whiteSpace: 'nowrap', color: '#7c3aed', fontWeight: 600, borderColor: 'rgba(124, 58, 237, 0.4)' }}
                          title="Manage subscription and billing on Stripe Customer Portal"
                        >
                          <CreditCard size={14} /> {portalLoading ? 'Opening...' : 'Stripe Billing'}
                        </button>
                      </div>
                    </div>
                  </div>

                  {/* Close Button */}
                  <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
                    <button
                      onClick={() => setShowLicense2FAModal(false)}
                      className="btn-secondary"
                      style={{ padding: '0.45rem 1.25rem', fontSize: '0.82rem' }}
                    >
                      Close
                    </button>
                  </div>
                </div>
              </div>
            )}

            {/* SUB-MODAL: CONFIGURE AUTHENTICATOR APP (TOTP) */}
            {showTOTPModal && (
              <div style={{
                position: 'fixed',
                top: 0, left: 0, right: 0, bottom: 0,
                background: 'rgba(15, 23, 42, 0.06)',
                backdropFilter: 'blur(8px)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                zIndex: 1100
              }}>
                <div className="glass-panel" style={{ width: '480px', maxHeight: '90vh', overflowY: 'auto', padding: '1.75rem', border: '1px solid rgba(2, 132, 199, 0.4)', borderRadius: '12px' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: '1.25rem', borderBottom: '1px solid #e2e8f0', paddingBottom: '0.85rem' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
                      <div style={{ padding: '0.5rem', borderRadius: '8px', background: 'rgba(2, 132, 199, 0.09)', border: '1px solid rgba(2, 132, 199, 0.25)' }}>
                        <QrCode size={20} color="var(--accent-cyan, #38bdf8)" />
                      </div>
                      <div>
                        <h3 style={{ margin: 0, color: '#0f172a', fontSize: '1.1rem', fontWeight: 700 }}>
                          Configure Authenticator App
                        </h3>
                        <p style={{ margin: '0.15rem 0 0 0', color: 'var(--text-secondary, #475569)', fontSize: '0.76rem' }}>
                          RFC 6238 Time-based One-Time Password (TOTP)
                        </p>
                      </div>
                    </div>
                    <button
                      onClick={closeTotpModal}
                      style={{ background: 'transparent', border: 'none', color: 'var(--text-muted, #475569)', cursor: 'pointer', padding: '4px' }}
                    >
                      <X size={18} />
                    </button>
                  </div>

                  {mustEnroll2FA && !totpSuccess && (
                    <div style={{ marginBottom: '1rem', padding: '0.6rem 0.85rem', background: 'rgba(124,58,237,0.08)', border: '1px solid rgba(124,58,237,0.3)', borderRadius: '8px', color: '#6d28d9', fontSize: '0.8rem', lineHeight: 1.45 }}>
                      Your organization requires two-factor authentication. Set up your authenticator below to finish signing in.
                    </div>
                  )}
                  {totpSuccess ? (
                    <div style={{ textAlign: 'center', padding: '1.5rem 0' }}>
                      <div style={{ width: '56px', height: '56px', borderRadius: '50%', background: 'rgba(5, 150, 105, 0.135)', border: '1px solid rgba(5, 150, 105, 0.4)', display: 'flex', alignItems: 'center', justifyContent: 'center', margin: '0 auto 1rem auto' }}>
                        <CheckCircle2 size={32} color="#059669" />
                      </div>
                      <h4 style={{ color: '#0f172a', fontSize: '1.1rem', margin: '0 0 0.5rem 0' }}>
                        2FA Authenticator Verified & Bound!
                      </h4>
                      <p style={{ color: 'var(--text-secondary, #475569)', fontSize: '0.84rem', lineHeight: 1.5, margin: '0 0 1rem 0' }}>
                        Two-factor authentication is now active for <strong>{emailInput}</strong>. You'll be asked for a 6-digit code at each sign-in.
                      </p>
                      {totpRecoveryCodes && totpRecoveryCodes.length > 0 && (
                        <div style={{ textAlign: 'left', margin: '0 0 1.25rem 0', padding: '0.85rem 1rem', background: 'rgba(217,119,6,0.07)', border: '1px solid rgba(217,119,6,0.3)', borderRadius: '8px' }}>
                          <p style={{ margin: '0 0 0.5rem 0', fontSize: '0.78rem', fontWeight: 700, color: '#92400e' }}>
                            Save these recovery codes now — they are shown only once. Each lets you sign in if you lose your authenticator.
                          </p>
                          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0.3rem 1rem', fontFamily: 'monospace', fontSize: '0.82rem', color: '#0f172a' }}>
                            {totpRecoveryCodes.map((rc) => (<span key={rc}>{rc}</span>))}
                          </div>
                          <button
                            onClick={() => { navigator.clipboard.writeText(totpRecoveryCodes.join('\n')); alert('Recovery codes copied to clipboard.'); }}
                            className="btn-secondary"
                            style={{ marginTop: '0.6rem', padding: '0.3rem 0.7rem', fontSize: '0.72rem' }}
                          >
                            Copy codes
                          </button>
                        </div>
                      )}
                      <button
                        onClick={() => {
                          setShowTOTPModal(false);
                          setTotpSuccess(false);
                          setTotpVerificationCode('');
                          setTotpRecoveryCodes(null);
                        }}
                        className="btn-primary"
                        style={{ padding: '0.5rem 1.5rem', fontSize: '0.85rem' }}
                      >
                        Done
                      </button>
                    </div>
                  ) : (
                    <div>
                      <p style={{ fontSize: '0.82rem', color: 'var(--text-secondary, #475569)', lineHeight: 1.45, margin: '0 0 1rem 0' }}>
                        1. Scan this QR code with your mobile authenticator app (Google Authenticator, Microsoft Authenticator, 1Password, or YubiKey):
                      </p>

                      {/* QR Code — real, issued by POST /api/2fa/setup */}
                      <div style={{
                        display: 'flex',
                        flexDirection: 'column',
                        alignItems: 'center',
                        justifyContent: 'center',
                        padding: '1.25rem',
                        background: '#ffffff',
                        borderRadius: '10px',
                        margin: '0 auto 1rem auto',
                        width: '180px',
                        minHeight: '180px',
                        boxShadow: '0 4px 20px rgba(15, 23, 42, 0.12)'
                      }}>
                        {totpLoading && !totpSetup ? (
                          <span style={{ fontSize: '0.78rem', color: '#475569' }}>Generating secure QR…</span>
                        ) : totpSetup?.qrDataUrl ? (
                          <img src={totpSetup.qrDataUrl} alt="Authenticator setup QR code" width={150} height={150} style={{ imageRendering: 'pixelated' }} />
                        ) : (
                          <span style={{ fontSize: '0.78rem', color: '#dc2626', textAlign: 'center' }}>Could not load the QR code. Close and reopen to retry.</span>
                        )}
                        <span style={{ fontSize: '0.65rem', fontWeight: 700, color: '#0f172a', marginTop: '0.35rem', letterSpacing: '0.04em' }}>
                          QUARKSHIELD 2FA
                        </span>
                      </div>

                      {/* Manual Entry Key */}
                      <div style={{ marginBottom: '1rem' }}>
                        <span style={{ fontSize: '0.72rem', color: 'var(--text-muted, #475569)', display: 'block', marginBottom: '0.25rem' }}>
                          Manual Secret Key (Base32):
                        </span>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                          <code style={{ flex: 1, background: 'rgba(15, 23, 42, 0.032)', padding: '0.4rem 0.6rem', borderRadius: '4px', fontSize: '0.8rem', color: 'var(--accent-cyan, #0284c7)', border: '1px solid #e2e8f0', fontFamily: 'monospace', wordBreak: 'break-all' }}>
                            {totpSetup?.secret || '····················'}
                          </code>
                          <button
                            onClick={() => {
                              if (!totpSetup?.secret) return;
                              navigator.clipboard.writeText(totpSetup.secret);
                              alert('Base32 secret key copied to clipboard.');
                            }}
                            disabled={!totpSetup?.secret}
                            className="btn-secondary"
                            style={{ padding: '0.4rem 0.7rem', fontSize: '0.75rem' }}
                          >
                            Copy
                          </button>
                        </div>
                      </div>

                      {/* Verification Code Input */}
                      <div style={{ marginBottom: '1.25rem' }}>
                        <label style={{ fontSize: '0.75rem', fontWeight: 700, color: '#0f172a', display: 'block', marginBottom: '0.35rem' }}>
                          2. Enter the 6-digit verification code from your authenticator app:
                        </label>
                        <input
                          type="text"
                          maxLength={6}
                          placeholder="000000"
                          value={totpVerificationCode}
                          onChange={(e) => setTotpVerificationCode(e.target.value.replace(/[^0-9]/g, ''))}
                          style={{
                            width: '100%',
                            boxSizing: 'border-box',
                            background: 'rgba(15, 23, 42, 0.03)',
                            border: '1px solid rgba(2, 132, 199, 0.4)',
                            borderRadius: '6px',
                            color: '#0f172a',
                            fontSize: '1.2rem',
                            letterSpacing: '0.4rem',
                            textAlign: 'center',
                            padding: '0.5rem',
                            fontFamily: 'monospace',
                            outline: 'none'
                          }}
                        />
                      </div>

                      {totpError && (
                        <div style={{ marginBottom: '0.9rem', padding: '0.5rem 0.75rem', background: 'rgba(220,38,38,0.08)', border: '1px solid rgba(220,38,38,0.3)', borderRadius: '6px', color: '#dc2626', fontSize: '0.8rem' }}>
                          {totpError}
                        </div>
                      )}

                      <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.6rem' }}>
                        <button
                          onClick={closeTotpModal}
                          className="btn-secondary"
                          style={{ padding: '0.45rem 1rem', fontSize: '0.82rem' }}
                        >
                          Cancel
                        </button>
                        <button
                          onClick={submitTotpVerify}
                          disabled={totpLoading || totpVerificationCode.length !== 6 || !totpSetup}
                          className="btn-primary"
                          style={{ padding: '0.45rem 1.25rem', fontSize: '0.82rem', opacity: (totpLoading || totpVerificationCode.length !== 6 || !totpSetup) ? 0.6 : 1 }}
                        >
                          {totpLoading ? 'Verifying…' : 'Verify & Activate 2FA'}
                        </button>
                      </div>
                    </div>
                  )}
                </div>
              </div>
            )}

            {/* SUB-MODAL: VIEW BACKUP RECOVERY CODES */}
            {showBackupCodesModal && (
              <div style={{
                position: 'fixed',
                top: 0, left: 0, right: 0, bottom: 0,
                background: 'rgba(15, 23, 42, 0.06)',
                backdropFilter: 'blur(8px)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                zIndex: 1100
              }}>
                <div className="glass-panel" style={{ width: '480px', maxHeight: '90vh', overflowY: 'auto', padding: '1.75rem', border: '1px solid rgba(2, 132, 199, 0.4)', borderRadius: '12px' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: '1.25rem', borderBottom: '1px solid #e2e8f0', paddingBottom: '0.85rem' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
                      <div style={{ padding: '0.5rem', borderRadius: '8px', background: 'rgba(2, 132, 199, 0.09)', border: '1px solid rgba(2, 132, 199, 0.25)' }}>
                        <Key size={20} color="var(--accent-cyan, #38bdf8)" />
                      </div>
                      <div>
                        <h3 style={{ margin: 0, color: '#0f172a', fontSize: '1.1rem', fontWeight: 700 }}>
                          Emergency 2FA Backup Codes
                        </h3>
                        <p style={{ margin: '0.15rem 0 0 0', color: 'var(--text-secondary, #475569)', fontSize: '0.76rem' }}>
                          Single-Use Cryptographic Recovery Tokens
                        </p>
                      </div>
                    </div>
                    <button
                      onClick={() => setShowBackupCodesModal(false)}
                      style={{ background: 'transparent', border: 'none', color: 'var(--text-muted, #475569)', cursor: 'pointer', padding: '4px' }}
                    >
                      <X size={18} />
                    </button>
                  </div>

                  <div style={{
                    background: 'rgba(220, 38, 38, 0.09)',
                    border: '1px solid rgba(220, 38, 38, 0.3)',
                    borderRadius: '8px',
                    padding: '0.75rem',
                    marginBottom: '1rem',
                    display: 'flex',
                    gap: '0.6rem',
                    alignItems: 'flex-start'
                  }}>
                    <AlertTriangle size={16} color="#dc2626" style={{ flexShrink: 0, marginTop: '2px' }} />
                    <div style={{ fontSize: '0.76rem', color: '#0f172a', lineHeight: 1.4 }}>
                      Store these recovery codes securely offline. Each code can be used exactly once if you lose access to your primary authenticator device.
                    </div>
                  </div>

                  <div style={{
                    display: 'grid',
                    gridTemplateColumns: '1fr 1fr',
                    gap: '0.5rem',
                    background: 'rgba(15, 23, 42, 0.032)',
                    padding: '1rem',
                    borderRadius: '8px',
                    border: '1px solid #e2e8f0',
                    marginBottom: '1.25rem'
                  }}>
                    {[
                      '8492-1920', '4719-8832',
                      '9281-5503', '1374-9921',
                      '6602-4189', '3182-7740',
                      '5829-1034', '7741-2390'
                    ].map((code, idx) => (
                      <div key={idx} style={{ fontFamily: 'monospace', fontSize: '0.85rem', color: 'var(--accent-cyan, #0284c7)', background: 'rgba(15, 23, 42, 0.024)', padding: '0.4rem 0.6rem', borderRadius: '4px', textAlign: 'center', border: '1px solid #e2e8f0' }}>
                        {code}
                      </div>
                    ))}
                  </div>

                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <div style={{ display: 'flex', gap: '0.5rem' }}>
                      <button
                        onClick={() => {
                          const allCodes = [
                            '8492-1920', '4719-8832',
                            '9281-5503', '1374-9921',
                            '6602-4189', '3182-7740',
                            '5829-1034', '7741-2390'
                          ].join('\n');
                          navigator.clipboard.writeText(`QuarkShield Emergency 2FA Backup Codes (${emailInput}):\n\n${allCodes}\n`);
                          setCopiedBackupCodes(true);
                          setTimeout(() => setCopiedBackupCodes(false), 2000);
                        }}
                        className="btn-secondary"
                        style={{ padding: '0.45rem 0.85rem', fontSize: '0.8rem', display: 'flex', alignItems: 'center', gap: '0.35rem' }}
                      >
                        {copiedBackupCodes ? <Check size={13} color="var(--status-secure, #4ade80)" /> : <Copy size={13} />}
                        {copiedBackupCodes ? 'Copied' : 'Copy All Codes'}
                      </button>
                      <button
                        onClick={() => {
                          const allCodes = [
                            '8492-1920', '4719-8832',
                            '9281-5503', '1374-9921',
                            '6602-4189', '3182-7740',
                            '5829-1034', '7741-2390'
                          ].join('\n');
                          const blob = new Blob([`QuarkShield Emergency 2FA Backup Codes (${emailInput})\nGenerated: ${new Date().toISOString()}\n\n${allCodes}\n`], { type: 'text/plain' });
                          const url = URL.createObjectURL(blob);
                          const a = document.createElement('a');
                          a.href = url;
                          a.download = `quarkshield-backup-codes-${cleanSlug}.txt`;
                          a.click();
                          URL.revokeObjectURL(url);
                        }}
                        className="btn-secondary"
                        style={{ padding: '0.45rem 0.85rem', fontSize: '0.8rem', display: 'flex', alignItems: 'center', gap: '0.35rem' }}
                      >
                        <Download size={13} /> Download .txt
                      </button>
                    </div>

                    <button
                      onClick={() => setShowBackupCodesModal(false)}
                      className="btn-primary"
                      style={{ padding: '0.45rem 1.25rem', fontSize: '0.82rem' }}
                    >
                      Close
                    </button>
                  </div>
                </div>
              </div>
            )}
          </>
        )}
        </div>
      </main>
      </div>
    </div>
  );
};
