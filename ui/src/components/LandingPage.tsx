import React, { useState, useEffect, useRef } from 'react';
import '../landing.css';
import {
  ShieldAlert,
  Terminal,
  Download,
  ExternalLink,
  ArrowRight,
  CheckCircle2,
  AlertTriangle,
  Server,
  Laptop,
  Building,
  RefreshCw,
  Copy,
  Check,
  Shield,
  X,
  FileCode,
  Zap,
  Activity,
  Key,
  Lock,
  Eye,
  EyeOff,
  ShieldCheck,
  Calendar,
  Radio,
  Globe,
  Menu,
  ChevronDown,
  FileText,
  BookOpen,
  Briefcase,
  Users,
  LifeBuoy,
  Mail,
  MessageSquare,
  HelpCircle,
  Compass,
  Send,
  Sparkles,
  MapPin,
  Clock,
  ArrowUpRight,
  Layers,
  Code,
  Award,
  GitBranch,
  Presentation,
  LogOut,
  User,
  CreditCard,
  Star,
  ChevronUp,
  Cpu,
  Search,
  FileCheck
} from 'lucide-react';
import HelpFeedbackWidget from './HelpFeedbackWidget';
import { CryptographicPostureCard, calculatePostureMetrics, PostureMetrics } from './CryptographicPostureCard';

// Agent versions offered on the downloads section. The main buttons, the install
// script and console push-upgrade all use the unversioned files in /downloads
// (CURRENT_AGENT_VERSION). A second version is published side by side in its own
// folder and listed as an extra link; set NEWER_AGENT to null to hide it.
const CURRENT_AGENT_VERSION = '2.3.4';
const NEWER_AGENT: { version: string; base: string } | null = null;


interface LandingPageProps {
  onLaunchConsole: (initialTab?: 'dashboard' | 'cbom' | 'tokens' | 'git' | 'admin' | 'planner', userEmail?: string) => void;
}

interface ProbeResultPreset {
  pqc: boolean;
  kx: string;
  tls: string;
  cipher: string;
  cert: string;
}

const FREE_EMAIL_PROVIDERS = [
  'gmail.com', 'yahoo.com', 'outlook.com', 'hotmail.com',
  'icloud.com', 'aol.com', 'proton.me', 'protonmail.com',
  'gmx.com', 'live.com', 'msn.com'
];

const PROBE_PRESETS: Record<string, ProbeResultPreset> = {
  'cloudflare.com': { pqc: true, kx: 'X25519MLKEM768 (hybrid)', tls: 'TLS 1.3', cipher: 'TLS_AES_256_GCM_SHA384', cert: 'ECDSA P-256' },
  'google.com':     { pqc: true, kx: 'X25519MLKEM768 (hybrid)', tls: 'TLS 1.3', cipher: 'TLS_AES_256_GCM_SHA384', cert: 'ECDSA P-256' },
  'microsoft.com':  { pqc: false, kx: 'ECDHE secp384r1', tls: 'TLS 1.3', cipher: 'TLS_AES_256_GCM_SHA384', cert: 'RSA-2048' },
  'github.com':     { pqc: false, kx: 'ECDHE X25519', tls: 'TLS 1.3', cipher: 'TLS_AES_128_GCM_SHA256', cert: 'ECDSA P-256' },
  'apple.com':      { pqc: false, kx: 'ECDHE secp256r1', tls: 'TLS 1.3', cipher: 'TLS_CHACHA20_POLY1305_SHA256', cert: 'ECDSA P-256' },
  'amazon.com':     { pqc: false, kx: 'ECDHE secp256r1', tls: 'TLS 1.3', cipher: 'TLS_AES_128_GCM_SHA256', cert: 'RSA-2048' },
  'meta.com':       { pqc: false, kx: 'ECDHE X25519', tls: 'TLS 1.3', cipher: 'TLS_AES_128_GCM_SHA256', cert: 'ECDSA P-256' },
  'linkedin.com':   { pqc: false, kx: 'ECDHE secp384r1', tls: 'TLS 1.2', cipher: 'ECDHE-RSA-AES256-GCM-SHA384', cert: 'RSA-2048' }
};

const SECTOR_BENCHMARKS = [
  { name: 'Healthcare & Life Sciences', short: 'Healthcare', meta: 'HIPAA · X25 Y5 Z7', x: 25, y: 5, z: 7 },
  { name: 'Defense & Aerospace', short: 'Defense & Aerospace', meta: 'CNSA 2.0 · X30 Y7 Z5', x: 30, y: 7, z: 5 },
  { name: 'Financial Services', short: 'Financial Services', meta: 'PCI · X10 Y4 Z7', x: 10, y: 4, z: 7 },
  { name: 'Corporate IP & Technology', short: 'Corporate IP / Tech', meta: 'SaaS · X15 Y3 Z7', x: 15, y: 3, z: 7 }
];

// ---------------------------------------------------------
// Marketing site routes and static content
// ---------------------------------------------------------
type SitePage = 'home' | 'pricing' | 'pilot' | 'download' | 'radar' | 'faq' | 'about' | 'careers';

const SITE_ROUTES: Record<string, SitePage> = {
  '/': 'home',
  '/pricing': 'pricing',
  '/pilot': 'pilot',
  '/download': 'download',
  '/regulatory-radar': 'radar',
  '/faq': 'faq',
  '/about': 'about',
  '/careers': 'careers',
};

// The homepage used to hold every section; keep old shared links working.
const LEGACY_ANCHORS: Record<string, string> = {
  '#pricing': '/pricing',
  '#downloads': '/download',
  '#faq': '/faq',
  '#cnsa-news': '/regulatory-radar',
  '#about-us': '/about',
  '#careers': '/careers',
};

const PAGE_META: Record<SitePage, { title: string; description: string; path: string }> = {
  home: { path: '/', title: 'QuarkShield · Post-quantum cryptography discovery and migration', description: 'QuarkShield finds the cryptography across your servers, endpoints, certificates and cloud keys, flags what a quantum computer could break, and turns it into a migration plan.' },
  pricing: { path: '/pricing', title: 'Pricing · QuarkShield', description: 'QuarkShield pricing: Entry, Scale and Enterprise tiers, sovereign instances for GovCloud, EU, APAC and India, and MSP partner licensing.' },
  pilot: { path: '/pilot', title: 'Pathfinder Pilot: 25 endpoints free for six months · QuarkShield', description: 'Run Enterprise QuarkShield on up to 25 endpoints at no cost from January through June 30, 2027, worth $7,500. Open to the first 50 organizations that apply by December 31, 2026.' },
  download: { path: '/download', title: 'Download the scanner · QuarkShield', description: 'Download the code-signed QuarkShield scanner for Windows, macOS and Linux, or install the CLI.' },
  radar: { path: '/regulatory-radar', title: 'Regulatory radar · QuarkShield', description: 'The CNSA 2.0 timeline and the NIST, NSA, OMB and CISA guidance behind post-quantum cryptography migration.' },
  faq: { path: '/faq', title: 'Post-quantum FAQ · QuarkShield', description: 'Answers on cryptographic key discovery, zero-exfiltration scanning, harvest-now-decrypt-later, CBOMs and Mosca’s inequality.' },
  about: { path: '/about', title: 'About · QuarkShield', description: 'QuarkShield is built by FedMitigate LLC, a defense technology consultancy focused on post-quantum readiness.' },
  careers: { path: '/careers', title: 'Careers · QuarkShield', description: 'Open roles in post-quantum cryptography, systems security and product engineering at QuarkShield.' },
};

// Mirrors the anonymized sample served by GET /api/cbom/fleet.
const SAMPLE_INVENTORY: { asset: string; algorithm: string; use: string; status: 'high' | 'medium' | 'safe' }[] = [
  { asset: 'edge-lb-01', algorithm: 'RSA-2048', use: 'TLS certificate', status: 'high' },
  { asset: 'api-gateway-02', algorithm: 'ECDSA P-256', use: 'Leaf certificate', status: 'high' },
  { asset: 'vpn-ipsec-01', algorithm: 'ECDH secp256r1', use: 'Key exchange', status: 'medium' },
  { asset: 'bastion-01', algorithm: 'RSA-4096', use: 'SSH host key', status: 'medium' },
  { asset: 'mtls-mesh', algorithm: 'X25519MLKEM768', use: 'Service identity', status: 'safe' },
  { asset: 'code-signing', algorithm: 'ML-DSA', use: 'Release signing', status: 'safe' },
];
const STATUS_LABEL = { high: 'High', medium: 'Medium', safe: 'Safe' } as const;

// Pathfinder Pilot: 25 endpoints of Enterprise features at no cost for six months
// (onboarding in the first two weeks of January 2027, ending PILOT_END). Value is
// 25 endpoints × $50 a month × 6 months. First PILOT_SEATS organizations that apply by
// PILOT_APPLY_BY. Seat cap and end date are not enforced in code: licences are issued by hand.
// Feature wording is checked against the code: Copilot calls a hosted model, so no
// offline / SCIF claim; Git scanning covers GitHub/GitLab/Bitbucket; the vault connectors
// match the console's "Add Enterprise Vault Connector" provider list.
const PILOT_END = 'June 30, 2027';
// Bump when the Evaluation Agreement text changes: each request records the version accepted.
const EVALUATION_AGREEMENT_VERSION = '2026-12-15';
const PILOT_APPLY_BY = 'December 31, 2026';
const PILOT_SEATS = 50;
const PILOT_MONTHLY = '$1,250';
const PILOT_VALUE = '$7,500';
const PILOT_FEATURES = [
  'Cloud fleet control plane and tenant orchestration',
  'Automated cryptographic drift detection',
  'Continuous CBOM and CSV export',
  'Group enrollment through Intune and Jamf',
  'Remote Git scanner (GitHub / GitLab / Bitbucket)',
  'Enterprise vault connectors: AWS KMS, Azure Key Vault, HashiCorp Vault, Google Cloud KMS, Microsoft AD CS (agent)',
  'Full QS Copilot AI',
  'Dedicated tenant subdomain and isolated channel',
  'Enterprise 2FA and role-based access policies',
];
const PILOT_STEPS = [
  { title: `Apply by ${PILOT_APPLY_BY}`, body: `Places go to the first ${PILOT_SEATS} organizations. We confirm your place and send the evaluation agreement.` },
  { title: 'January: onboarding', body: 'In the first two weeks of January, a 30-minute call to scope the 25 endpoints, then we issue your pilot licence and tenant.' },
  { title: 'February to April: results and the plan', body: 'Your quantum risk grade, a CycloneDX CBOM of the endpoints in scope, a drift report and a phased PQC migration roadmap.' },
  { title: 'June: executive readout', body: `What we found and what to do next, ahead of the pilot ending on ${PILOT_END}.` },
];

const GOV_STEPS = [
  { title: 'Sign in to Tradewinds', body: 'Government customers create a TSM account at tradewindai.com.' },
  { title: 'Watch the solution video', body: 'Search for QuarkShield or FedMitigate LLC to find our Awardable solution video.' },
  { title: 'Ask us, or start the award', body: 'Leave a question in the video comments, request a briefing here, or bring the listing to your contracting office.' },
];

const HOW_STEPS = [
  { title: 'Discover', body: 'Find cryptographic assets across servers, endpoints, certificates, TLS, SSH, VPN and cloud.' },
  { title: 'Analyze', body: 'Identify algorithms, key types and protocols, and separate Shor-vulnerable public-key cryptography by purpose.' },
  { title: 'Prioritize', body: 'Weigh each finding against harvest-now-decrypt-later exposure and business context, so you know what to migrate first.' },
  { title: 'Remediate', body: 'Get verification steps and a phased PQC migration roadmap your teams can execute.' },
];

type MenuLink = { href: string; title: string; external?: boolean; onClick?: (e: React.MouseEvent) => void };
type MenuItem = MenuLink & { desc: string; icon: React.ReactNode; tag?: string };
type MegaMenu = { id: string; label: string; railTitle: string; rail: MenuLink[]; items: MenuItem[] };

// One product, six capabilities. Wording stays inside what ships today: the
// certificate inventory is a preview, the graph is a paid add-on, and FIPS /
// CMVP status is reported, never certified.
const PLATFORM_CAPABILITIES: { id: string; title: string; short: string; body: string; icon: React.ReactNode; tag?: string }[] = [
  {
    id: 'cap-discovery', title: 'Crypto discovery and CBOM', icon: <Search />,
    short: 'Find every key, certificate and algorithm',
    body: 'Agents for Windows, macOS and Linux, plus agentless TLS probes, Git scans and SBOM ingest, inventory your keys, certificates, algorithms and protocols. Export the result as a CycloneDX 1.6 cryptographic bill of materials.',
  },
  {
    id: 'cap-fips', title: 'FIPS and CMVP compliance', icon: <FileCheck />,
    short: 'Algorithm and module evidence for assessors',
    body: 'Each algorithm found is graded against NIST SP 800-131A and FIPS 203, 204 and 205, with its published or draft sunset date. Anything that cannot be determined is reported as not determined. Keys held in a cloud KMS or vault are matched to the CMVP certificate the provider publishes. QuarkShield reports validation status; it does not test or certify modules.',
  },
  {
    id: 'cap-pki', title: 'PKI and CA readiness', icon: <GitBranch />,
    short: 'CA hierarchy, signatures and signing keys',
    body: 'Builds your certificate authority hierarchy from the certificate chains it has seen, shows which chains still sign with RSA or ECDSA, and counts the certificates and hosts under each CA. Signing keys in your inventory are grouped by role, such as code signing or SSH.',
  },
  {
    id: 'cap-certs', title: 'Certificate inventory', icon: <FileText />, tag: 'Preview',
    short: 'Certificates seen on your endpoints, and their expiry',
    body: 'A single list of the certificates QuarkShield has seen on the TLS endpoints you probe, where each one was seen and when it expires. Renewal automation is not part of the preview.',
  },
  {
    id: 'cap-graph', title: 'Threat and Risk Graph', icon: <Activity />, tag: 'Add-on',
    short: 'See where cryptographic risk concentrates',
    body: 'A graph of your hosts, services and cryptographic assets. Links are inferred from the data QuarkShield has collected, and each one shows its evidence and confidence, so you can see where quantum-vulnerable cryptography concentrates.',
  },
  {
    id: 'cap-copilot', title: 'PQC Copilot', icon: <Sparkles />,
    short: 'Ask questions, get hybrid-PQC configurations',
    body: 'Ask questions about your inventory, paste a certificate or configuration file for analysis, and get hybrid post-quantum configurations for NGINX, Envoy and OpenSSH.',
  },
];

const PERSONAS = [
  { role: 'CISO', quote: "Do I know where we're exposed to quantum-vulnerable cryptography?", gets: 'risk grade, priorities and roadmap' },
  { role: 'Security architect', quote: 'Which cryptographic dependencies need architectural change?', gets: 'asset relationships and migration design' },
  { role: 'Security engineer', quote: 'What do I fix, and how do I verify the change?', gets: 'findings, fixes and verification steps' },
  { role: 'GRC and compliance', quote: 'Can I produce evidence of our PQC readiness program?', gets: 'inventory, risk evidence and reporting' },
];

const PRICE_STRIP = [
  { tier: 'Entry', price: '$300', badge: '', body: 'Risk grade, baseline CBOM export and a board-level roadmap from a local audit of 5 endpoints.' },
  { tier: 'Scale', price: '$2,500', badge: 'Most popular', body: 'Fleet console for up to 50 endpoints, drift detection, continuous CBOM and Intune / Jamf enrollment.' },
  { tier: 'Enterprise', price: '$10,000', badge: '', body: 'Up to 250 endpoints, remote Git scanning, enterprise vault connectors, and a dedicated tenant.' },
];

const OS_ICON = {
  windows: (
    <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6"><path d="M3 5.5 10.5 4.5v7H3zM13 4.2 21 3v8.5h-8zM3 13h7.5v7L3 19zM13 13h8v8l-8-1.2z" strokeLinejoin="round" /></svg>
  ),
  macos: (
    <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round"><rect x="3" y="4" width="18" height="12" rx="1.5" /><path d="M8 20h8M12 16v4" /></svg>
  ),
  linux: (
    <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round"><rect x="3" y="4" width="18" height="16" rx="1.5" /><path d="m7 9 3 3-3 3M12 15h5" /></svg>
  ),
};

export const LandingPage: React.FC<LandingPageProps> = ({ onLaunchConsole }) => {
  // ---------------------------------------------------------
  // Public hero: anonymized "Sample Enterprise Fleet" posture (no real tenant data)
  // ---------------------------------------------------------
  // Anonymized "sample enterprise" posture for the public hero panel. The public
  // /api/cbom/fleet endpoint returns representative (not real-tenant) data.
  const [samplePosture, setSamplePosture] = useState<PostureMetrics>(() =>
    calculatePostureMetrics([], [], {
      totalAssets: 1284,
      quantumVuln: 517,
      hndlExposed: 143,
      configFindings: 38,
      pqcReady: 226,
      riskScore: 57
    })
  );

  useEffect(() => {
    fetch('/api/cbom/fleet')
      .then(res => res.ok ? res.json() : null)
      .then(data => {
        if (data && data.summary) {
          // Authoritative aggregate counts come from the endpoint's summary.
          setSamplePosture(calculatePostureMetrics([], data.machines || [], data.summary));
        } else if (data && data.assets && data.assets.length > 0) {
          setSamplePosture(calculatePostureMetrics(data.assets, data.machines || []));
        }
      })
      .catch(() => {});
  }, []);

  // ---------------------------------------------------------
  // Navigation & Resources Mega-Menu
  // ---------------------------------------------------------
  const [openMenu, setOpenMenu] = useState<string | null>(null);
  const navRef = useRef<HTMLElement>(null);
  const menuTimeoutRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  // Hover opens a menu; a click pins it, so the click that follows a hover does not close it again.
  const menuPinnedRef = useRef(false);

  useEffect(() => {
    const handleClickOutside = (e: MouseEvent) => {
      if (navRef.current && !navRef.current.contains(e.target as Node)) setOpenMenu(null);
    };
    const handleEscape = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setOpenMenu(null);
    };
    document.addEventListener('mousedown', handleClickOutside);
    document.addEventListener('keydown', handleEscape);
    return () => {
      document.removeEventListener('mousedown', handleClickOutside);
      document.removeEventListener('keydown', handleEscape);
    };
  }, []);

  // ---------------------------------------------------------
  // Mosca Planner State
  // ---------------------------------------------------------
  const [plannerSector, setPlannerSector] = useState(SECTOR_BENCHMARKS[0]);
  const [sx, setSx] = useState(25);
  const [sy, setSy] = useState(5);
  const [sz, setSz] = useState(7);

  const selectSector = (s: typeof SECTOR_BENCHMARKS[0]) => {
    setPlannerSector(s);
    setSx(s.x);
    setSy(s.y);
    setSz(s.z);
  };

  const plannerDeficit = (sx + sy) - sz;
  const plannerIsBad = plannerDeficit > 0;
  const plannerOp = plannerDeficit > 0 ? '>' : (plannerDeficit === 0 ? '=' : '<');

  // ---------------------------------------------------------
  // Live Outbound TLS Probe State
  // ---------------------------------------------------------
  const [probeHostInput, setProbeHostInput] = useState('cloudflare.com');
  const [probing, setProbing] = useState(false);
  const [probeLogs, setProbeLogs] = useState<Array<{ cls: string; text: string }>>([
    { cls: 'muted', text: '$ quarkshield probe --host cloudflare.com --tls1.3' },
    { cls: 'muted', text: 'Ready. Enter a host and run a probe, or pick a preset above.' }
  ]);
  const [probeVerdict, setProbeVerdict] = useState<{ pqc: boolean; kx: string; cert: string; tls: string } | null>(null);
  const termBodyRef = useRef<HTMLDivElement>(null);

  const cleanHost = (raw: string) => {
    return (raw || '').trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, '').replace(/:\d+$/, '');
  };

  // Runs a REAL TLS 1.3 socket probe of the host via POST /api/probe (SSRF-guarded,
  // public-endpoints only, rate-limited). The server uses the native Go PQC scanner
  // (FIPS 203 ML-KEM detection) with a Node tls.connect fallback, then returns the
  // negotiated protocol/cipher/key-exchange and certificate chain. We render the
  // real result in the terminal — no canned data.
  const runProbe = async (rawHost: string) => {
    if (probing) return;
    const host = cleanHost(rawHost);
    if (!host || host.indexOf('.') === -1) {
      setProbeLogs([
        { cls: 'muted', text: '$ quarkshield probe' },
        { cls: 'red', text: '! Enter a valid hostname, e.g. yourcompany.com' }
      ]);
      setProbeVerdict(null);
      return;
    }

    setProbing(true);
    setProbeHostInput(host);
    setProbeVerdict(null);

    const push = (item: { cls: string; text: string }) => {
      setProbeLogs(prev => [...prev, item]);
      if (termBodyRef.current) termBodyRef.current.scrollTop = termBodyRef.current.scrollHeight;
    };

    setProbeLogs([{ cls: 'muted', text: `$ quarkshield probe --host ${host} --tls1.3 --pq` }]);
    // Progressive "working" lines while the real handshake runs server-side.
    const pending = [
      window.setTimeout(() => push({ cls: 'muted', text: `→ resolving ${host} …` }), 300),
      window.setTimeout(() => push({ cls: 'muted', text: '→ TCP 443 connected · negotiating TLS handshake' }), 750),
      window.setTimeout(() => push({ cls: 'cyan', text: '→ ClientHello  key_share = [X25519MLKEM768, X25519, secp256r1]' }), 1200)
    ];
    const clearPending = () => pending.forEach(id => window.clearTimeout(id));

    // Internal signing keys (Phase 0): in parallel with the TLS probe, ask the IdP
    // for its token-signing keys. Best-effort — most hosts are not IdPs, so this
    // resolves to null and renders nothing. No extra wall-clock on the TLS result.
    const jwksPromise = fetch('/api/probe/jwks', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ target: host }),
      credentials: 'include'
    }).then(r => r.json()).catch(() => null);

    try {
      const res = await fetch('/api/probe', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ target: host }),
        credentials: 'include'
      });
      const data = await res.json().catch(() => ({} as any));
      clearPending();

      if (!res.ok || !data.success) {
        push({ cls: 'muted', text: `→ resolving ${host} …` });
        push({ cls: 'red', text: `! ${data.error || `probe failed (HTTP ${res.status})`}` });
        setProbeVerdict(null);
        setProbing(false);
        return;
      }

      const protocol = String(data.protocol || 'TLS').replace('TLSv', 'TLS ');
      const isTls13 = protocol.indexOf('1.3') !== -1;
      const isPQ = /secure/i.test(String(data.quantumStatus || ''));
      const kex = String(data.standard || data.cipher || 'ECDHE');
      const c0 = Array.isArray(data.certChain) && data.certChain[0] ? data.certChain[0] : null;
      // Prefer the server-MEASURED certificate signature (read from the cert DER and graded by
      // axis A1) over inferring it from the subject key size. Both RSA and ECDSA signatures are
      // Shor-vulnerable — only ML-DSA/SLH-DSA signatures are quantum-safe.
      const sig = data.signatureReadiness && data.signatureReadiness.measured ? data.signatureReadiness : null;
      const certBits = c0 ? (c0.bits || 2048) : 2048;
      const cert = sig
        ? String(sig.leafSignatureAlgorithm || 'classical signature')
        : (c0
          ? (c0.asn1Curve ? `ECDSA ${c0.asn1Curve}` : (certBits <= 571 ? `ECDSA P-${certBits}` : `RSA-${certBits}`))
          : 'RSA-2048');
      const certQuantumSafe = sig ? !!sig.pqSignature : /ml-dsa|dilithium|falcon|slh-dsa|sphincs/i.test(cert);

      push({ cls: isTls13 ? 'muted' : 'amber', text: `← ServerHello  ${protocol}${isTls13 ? '' : '  ⚠ no TLS 1.3'} · ${data.cipher || ''}` });
      push({ cls: isPQ ? 'green' : 'red', text: `← key_exchange  ${kex}${isPQ ? '  ✓ quantum-safe' : '  ✕ classical'}` });
      if (sig || c0) {
        push({ cls: certQuantumSafe ? 'green' : 'amber', text: `← certificate   ${cert}${certQuantumSafe ? '  ✓ PQ signature' : '  ⚠ Shor-vulnerable signature'}` });
      }

      // Certificate authority hierarchy (PKI Phase 0) — render the graded chain
      // root → leaf and flag the single weakest signature link that governs it.
      const pki = data.pkiHierarchy && data.pkiHierarchy.measured ? data.pkiHierarchy : null;
      if (pki && Array.isArray(pki.nodes) && pki.nodes.length > 1) {
        const clsFor = (status: string): 'green' | 'amber' | 'red' | 'muted' =>
          status === 'pq_approved' || status === 'approved' ? 'green'
            : status === 'acceptable' ? 'amber'
            : status === 'restricted' || status === 'disallowed' || status === 'non_fips' ? 'red'
            : 'muted';
        const roleLabel: Record<string, string> = { root: 'ROOT', intermediate: 'INT ', leaf: 'LEAF' };
        push({ cls: 'muted', text: `→ certificate authority chain · ${pki.nodeCount} certs · weakest signature governs` });
        pki.nodes.forEach((n: any, i: number) => {
          const branch = i === pki.nodes.length - 1 ? '└' : '├';
          const subj = String(n.subject || 'Unknown').slice(0, 38);
          if (n.trustAnchor) {
            // A self-signed root is trusted from the trust store, not by its own
            // signature — show it as context, not a graded (and misleading) verdict.
            push({
              cls: 'muted',
              text: `  ${branch} ${roleLabel[n.role] || n.role}  ${subj}  ${n.signatureAlgorithm}  · trust anchor (not path-validated)`,
            });
            return;
          }
          const mark = (n.status === 'pq_approved' || n.status === 'approved') ? '✓'
            : n.status === 'unknown' ? '?' : '⚠';
          const weak = n.isWeakestLink ? '   ⟵ weakest link' : '';
          push({
            cls: clsFor(String(n.status)),
            text: `  ${branch} ${roleLabel[n.role] || n.role}  ${subj}  ${n.signatureAlgorithm}  ${mark} ${n.statusLabel}${weak}`,
          });
        });
        push({ cls: 'muted', text: `  ${pki.scopeNote}` });
      }

      // Token-signing keys (internal signing keys, Phase 0). Renders only when the
      // probed host is an identity provider with a discoverable JWKS.
      try {
        const jwksData: any = await jwksPromise;
        const sk = jwksData && jwksData.signingKeys && jwksData.signingKeys.measured ? jwksData.signingKeys : null;
        if (sk && Array.isArray(sk.keys) && sk.keys.length > 0) {
          const clsForSk = (status: string): 'green' | 'amber' | 'red' | 'muted' =>
            status === 'pq_approved' || status === 'approved' ? 'green'
              : status === 'acceptable' ? 'amber'
              : status === 'restricted' || status === 'disallowed' || status === 'non_fips' ? 'red'
              : 'muted';
          push({ cls: 'muted', text: `→ identity token-signing keys · ${sk.keyCount} key(s)${sk.issuer ? ` · ${String(sk.issuer).replace(/^https?:\/\//, '')}` : ''}` });
          sk.keys.forEach((k: any, i: number) => {
            const branch = i === sk.keys.length - 1 ? '└' : '├';
            const mark = (k.status === 'pq_approved' || k.status === 'approved') ? '✓' : k.status === 'unknown' ? '?' : '⚠';
            push({
              cls: clsForSk(String(k.status)),
              text: `  ${branch} ${String(k.joseAlg).padEnd(8)} ${k.algorithmLabel}${k.keyBits ? `-${k.keyBits}` : ''}  ${mark} ${k.statusLabel}${k.pqSignature ? '' : '  ⚠ Shor-forgeable token signature'}`,
            });
          });
          push({ cls: 'muted', text: `  ${sk.scopeNote}` });
        }
      } catch { /* best-effort; ignore */ }

      push({ cls: 'muted', text: `→ analysis complete · ${data.quantumStatus || (isPQ ? 'Post-Quantum Secure' : 'Quantum Vulnerable')}` });

      setProbeVerdict({ pqc: isPQ, kx: kex, cert, tls: protocol });
      setProbing(false);
    } catch (e: any) {
      clearPending();
      push({ cls: 'red', text: `! probe error: ${e?.message || 'network error — please try again'}` });
      setProbeVerdict(null);
      setProbing(false);
    }
  };

  // ---------------------------------------------------------
  // Pricing Billing Switch
  // ---------------------------------------------------------
  const [isAnnualBilling, setIsAnnualBilling] = useState(false);

  // ---------------------------------------------------------
  // Copy Quick Install Command
  // ---------------------------------------------------------
  const [isCopiedInstall, setIsCopiedInstall] = useState(false);
  const copyInstallCmd = () => {
    const cmd = `# 1. Download the Linux scanner (macOS: use the .dmg instead)\ncurl -fsSL https://quarkshield.ai/downloads/quarkshield-scanner-linux-amd64 -o quarkshield-scanner\n# 2. Make it executable\nchmod +x quarkshield-scanner\n# 3. Launch the interactive dashboard (local-first, no data leaves the host)\n./quarkshield-scanner --server https://quarkshield.ai`;
    navigator.clipboard?.writeText(cmd).then(() => {
      setIsCopiedInstall(true);
      setTimeout(() => setIsCopiedInstall(false), 2000);
    }).catch(() => {
      setIsCopiedInstall(true);
      setTimeout(() => setIsCopiedInstall(false), 2000);
    });
  };

  // ---------------------------------------------------------
  // Toast Notifications
  // ---------------------------------------------------------
  const [toastMessage, setToastMessage] = useState<string | null>(null);
  const toastTimeoutRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const showToast = (msg: string) => {
    if (toastTimeoutRef.current) clearTimeout(toastTimeoutRef.current);
    setToastMessage(msg);
    toastTimeoutRef.current = setTimeout(() => {
      setToastMessage(null);
    }, 2800);
  };

  // ---------------------------------------------------------
  // Download confirmation toast (downloads are native browser <a download>, which
  // give no on-page feedback — this makes it obvious so users don't re-click).
  const [dlToast, setDlToast] = useState<string | null>(null);
  const handleDownloadClick = (e: React.MouseEvent<HTMLDivElement>) => {
    const a = (e.target as HTMLElement).closest('a[download]') as HTMLAnchorElement | null;
    if (!a) return;
    const file = (a.getAttribute('href') || '').split('/').pop() || 'file';
    setDlToast(`Downloading ${file} — check your browser's Downloads folder.`);
    window.setTimeout(() => setDlToast(null), 5000);
  };

  // 3-Step Assessment Request Modal
  // ---------------------------------------------------------
  const [showAssessmentModal, setShowAssessmentModal] = useState(false);
  const [assessmentStep, setAssessmentStep] = useState<1 | 2 | 3>(1);
  const [selectedInterests, setSelectedInterests] = useState<string[]>(['PQC / Quantum Readiness']);
  const [assessmentForm, setAssessmentForm] = useState({
    name: '',
    email: '',
    company: '',
    role: '',
    size: ''
  });
  const [assessmentErrors, setAssessmentErrors] = useState<Record<string, string>>({});
  const [isSubmittingAssessment, setIsSubmittingAssessment] = useState(false);
  const [agreementAccepted, setAgreementAccepted] = useState(false);

  const openAssessmentModal = (initialInterest?: string) => {
    if (initialInterest && !selectedInterests.includes(initialInterest)) {
      setSelectedInterests(prev => [...prev, initialInterest]);
    }
    setAssessmentStep(1);
    setAssessmentErrors({});
    setShowAssessmentModal(true);
  };

  const toggleInterest = (interest: string) => {
    setSelectedInterests(prev =>
      prev.includes(interest) ? prev.filter(i => i !== interest) : [...prev, interest]
    );
  };

  const validateAssessmentStep2 = () => {
    const errs: Record<string, string> = {};
    if (!assessmentForm.name.trim()) errs.name = 'Please enter your name.';
    const email = assessmentForm.email.trim();
    if (!email) {
      errs.email = 'Please enter your work email.';
    } else if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      errs.email = "That doesn't look like a valid email.";
    } else {
      const domain = email.split('@')[1]?.toLowerCase();
      if (domain && FREE_EMAIL_PROVIDERS.includes(domain)) {
        errs.email = 'Please use your work email, not a personal one.';
      }
    }
    if (!assessmentForm.company.trim()) errs.company = 'Please enter your company.';
    if (!agreementAccepted) errs.agreement = 'Please accept the Evaluation Agreement to continue.';
    setAssessmentErrors(errs);
    return Object.keys(errs).length === 0;
  };

  const submitAssessment = async () => {
    if (!validateAssessmentStep2()) return;
    setIsSubmittingAssessment(true);
    try {
      const res = await fetch('/api/assessment', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: assessmentForm.name.trim(),
          email: assessmentForm.email.trim(),
          company: assessmentForm.company.trim(),
          role: assessmentForm.role || 'Unspecified',
          environmentSize: assessmentForm.size || 'Unspecified',
          interests: selectedInterests,
          benchmarkSector: plannerSector.name,
          source: 'assessment_modal',
          acceptedAgreement: agreementAccepted,
          agreementVersion: EVALUATION_AGREEMENT_VERSION
        })
      });
      if (!res.ok) {
        const body = await res.json().catch(() => ({}));
        setAssessmentErrors({ form: body?.error || 'We could not send your request. Please try again, or email PQCA@quarkshield.ai.' });
        return;
      }
      setAssessmentStep(3);
    } catch (e) {
      setAssessmentErrors({ form: 'We could not send your request. Please check your connection and try again, or email PQCA@quarkshield.ai.' });
    } finally {
      setIsSubmittingAssessment(false);
    }
  };

  // ---------------------------------------------------------
  // Support Form Modal
  // ---------------------------------------------------------
  const [showSupportModalState, setShowSupportModalState] = useState(false);
  const [supportForm, setSupportForm] = useState({
    name: '',
    email: '',
    company: '',
    category: 'Technical issue',
    subject: '',
    message: ''
  });
  const [supportErrors, setSupportErrors] = useState<Record<string, string>>({});
  const [supportSubmitted, setSupportSubmitted] = useState(false);
  const [isSubmittingSupport, setIsSubmittingSupport] = useState(false);

  // The Contact Support view is a dedicated page reached at #support (or #contact).
  // Both the landing-page "Support"/"Contact" nav links and the desktop agent dashboard's
  // "Help & Support" (which opens quarkshield.ai/#support) land on this same page, rendered
  // full-screen over the site rather than as a dimmed popup over the last-viewed section.
  useEffect(() => {
    const openIfSupportHash = () => {
      const h = window.location.hash.toLowerCase();
      if (h === '#support' || h === '#contact') setShowSupportModalState(true);
    };
    openIfSupportHash();
    window.addEventListener('hashchange', openIfSupportHash);
    return () => window.removeEventListener('hashchange', openIfSupportHash);
  }, []);

  // Open the support page by routing to #support so the URL is shareable and Back works.
  const openSupportPage = () => {
    if (window.location.hash.toLowerCase() === '#support') {
      setShowSupportModalState(true); // hashchange won't fire if already there
    } else {
      window.location.hash = 'support';
    }
    try { window.scrollTo(0, 0); } catch { /* no-op */ }
  };

  // Close the support page and drop the #support/#contact hash from the URL.
  const closeSupportPage = () => {
    setShowSupportModalState(false);
    const h = window.location.hash.toLowerCase();
    if (h === '#support' || h === '#contact') {
      history.replaceState(null, '', window.location.pathname + window.location.search);
    }
  };

  const validateSupport = () => {
    const errs: Record<string, string> = {};
    if (!supportForm.name.trim()) errs.name = 'Please enter your name.';
    const email = supportForm.email.trim();
    if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      errs.email = 'Please enter a valid work email.';
    }
    if (!supportForm.subject.trim()) errs.subject = 'Please add a subject.';
    if (!supportForm.message.trim()) errs.message = 'Please describe how we can help.';
    setSupportErrors(errs);
    return Object.keys(errs).length === 0;
  };

  const submitSupport = async () => {
    if (!validateSupport()) return;
    setIsSubmittingSupport(true);
    try {
      await fetch('/api/support', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(supportForm)
      });
    } catch (e) {
      // Fallback
    } finally {
      setIsSubmittingSupport(false);
      setSupportSubmitted(true);
    }
  };

  // ---------------------------------------------------------
  // Legal Reader Modal
  // ---------------------------------------------------------
  const [legalDoc, setLegalDoc] = useState<'privacy' | 'terms' | 'disclosure' | 'evaluation' | null>(null);
  const legalDocRef = useRef(legalDoc);
  useEffect(() => { legalDocRef.current = legalDoc; }, [legalDoc]);

  // ---------------------------------------------------------
  // Unified Console Authentication & Modals
  // ---------------------------------------------------------
  const [showSignInModal, setShowSignInModal] = useState(false);
  const [loginIdentifier, setLoginIdentifier] = useState('');
  const [loginPassword, setLoginPassword] = useState('');
  const [loginWorkspace, setLoginWorkspace] = useState('');
  const [login2FACode, setLogin2FACode] = useState('');
  const [showCareerModal, setShowCareerModal] = useState(false);
  const [openFaqIndex, setOpenFaqIndex] = useState<number | null>(null);
  const [showPassword, setShowPassword] = useState(false);
  const [isAuthenticating, setIsAuthenticating] = useState(false);
  const [signInError, setSignInError] = useState<string | null>(null);
  const [signInSuccessMsg, setSignInSuccessMsg] = useState<string | null>(null);

  // Cal.com embed loader — wires any element with data-cal-link to open a booking popup.
  useEffect(() => {
    try {
      (function (C: any, A: string, L: string) {
        const p = function (a: any, ar: any) { a.q.push(ar); };
        const d = C.document;
        C.Cal = C.Cal || function () {
          const cal = C.Cal; const ar = arguments;
          if (!cal.loaded) { cal.ns = {}; cal.q = cal.q || []; d.head.appendChild(d.createElement('script')).src = A; cal.loaded = true; }
          if (ar[0] === L) {
            const api: any = function () { p(api, arguments); };
            const namespace = ar[1]; api.q = api.q || [];
            if (typeof namespace === 'string') { cal.ns[namespace] = cal.ns[namespace] || api; p(cal.ns[namespace], ar); p(cal, ['initNamespace', namespace]); }
            else p(cal, ar);
            return;
          }
          p(cal, ar);
        };
      })(window, 'https://app.cal.com/embed/embed.js', 'init');
      (window as any).Cal('init', { origin: 'https://cal.com' });
      (window as any).Cal('ui', { hideEventTypeDetails: false, layout: 'month_view' });
    } catch (e) {
      /* embed is progressive enhancement; ignore load failures */
    }
  }, []);

  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        // A legal document opened from inside another dialog closes on its own first.
        if (legalDocRef.current) { setLegalDoc(null); return; }
        setShowSignInModal(false);
        setShowCareerModal(false);
        setShowForgotPasswordModal(false);
        setShowForceChangeModal(false);
        setShowAssessmentModal(false);
        setShowSupportModalState(false);
        setLegalDoc(null);
        setShowStripeModal(false);
      }
    };
    window.addEventListener('keydown', handleKeyDown);

    const hash = window.location.hash;
    const params = new URLSearchParams(window.location.search);
    if (hash === '#signin' || params.get('modal') === 'signin') {
      setShowSignInModal(true);
    } else if (hash === '#career-modal' || params.get('modal') === 'careers') {
      setShowCareerModal(true);
    }

    return () => window.removeEventListener('keydown', handleKeyDown);
  }, []);

  const [showForgotPasswordModal, setShowForgotPasswordModal] = useState(false);
  const [forgotEmail, setForgotEmail] = useState('');
  const [forgotSubmitted, setForgotSubmitted] = useState(false);
  const [forgotError, setForgotError] = useState<string | null>(null);

  const [showForceChangeModal, setShowForceChangeModal] = useState(false);
  const [forceChangeEmail, setForceChangeEmail] = useState('');
  const [forceCurrentPassword, setForceCurrentPassword] = useState('');
  const [forceNewPassword, setForceNewPassword] = useState('');
  const [forceConfirmPassword, setForceConfirmPassword] = useState('');
  const [forceChangeError, setForceChangeError] = useState<string | null>(null);
  const [forceChangeSuccess, setForceChangeSuccess] = useState<string | null>(null);
  const [showForceCurrent, setShowForceCurrent] = useState(false);
  const [showForceNew, setShowForceNew] = useState(false);
  const [showForceConfirm, setShowForceConfirm] = useState(false);

  const [showStripeModal, setShowStripeModal] = useState(false);
  const [stripeTier, setStripeTier] = useState<'entry' | 'scale' | 'enterprise'>('scale');
  const [stripeBillingCycle, setStripeBillingCycle] = useState<'monthly' | 'annual'>('annual');
  const [checkoutForm, setCheckoutForm] = useState({ companyName: '', contactName: '', email: '' });
  const [stripeLoading, setStripeLoading] = useState(false);
  const [stripeError, setStripeError] = useState<string | null>(null);

  const processSignInSuccess = (data: any, email: string) => {
    const cleanEmail = email.toLowerCase().trim();
    // The server's verified accountType is the only thing that decides which
    // console is launched; nothing is inferred from the email address.
    if (data.accountType === 'superadmin') {
      localStorage.setItem('quarkshield_user', email);
      sessionStorage.setItem('quarkshield_user', email);
      localStorage.setItem('quarkshield_role', data.role || 'Super Admin');
      sessionStorage.setItem('quarkshield_role', data.role || 'Super Admin');
      localStorage.setItem('quarkshield_account_type', 'superadmin');
      sessionStorage.setItem('quarkshield_account_type', 'superadmin');
      localStorage.setItem('quarkshield_customer_id', data.customerId || 'QS-ADMIN-001');
      sessionStorage.setItem('quarkshield_customer_id', data.customerId || 'QS-ADMIN-001');
      localStorage.setItem('quarkshield_customer_name', data.customerName || 'INTERNAL USER');
      sessionStorage.setItem('quarkshield_customer_name', data.customerName || 'INTERNAL USER');
      localStorage.setItem('quarkshield_license_tier', 'INTERNAL ROOT');
      sessionStorage.setItem('quarkshield_license_tier', 'INTERNAL ROOT');
      // A super admin belongs to no tenant: drop any workspace left by an earlier
      // tenant sign-in on this browser, or the console would open that tenant.
      ['quarkshield_workspace', 'quarkshield_tenant_slug']
        .forEach(k => { try { localStorage.removeItem(k); sessionStorage.removeItem(k); } catch { /* ignore */ } });
      // The session lives in the httpOnly cookie only; never mirror the JWT into
      // web storage where any XSS could read it.
      setSignInSuccessMsg('Verified Internal Super Admin. Launching Management Console...');
      setTimeout(() => {
        setShowSignInModal(false);
        setShowForceChangeModal(false);
        onLaunchConsole('admin', email);
      }, 400);
    } else {
      localStorage.setItem('quarkshield_user', email);
      sessionStorage.setItem('quarkshield_user', email);
      localStorage.setItem('quarkshield_role', data.role || (data.accountType === 'partner' ? 'Partner Admin' : 'Corporate Admin'));
      sessionStorage.setItem('quarkshield_role', data.role || (data.accountType === 'partner' ? 'Partner Admin' : 'Corporate Admin'));
      localStorage.setItem('quarkshield_account_type', data.accountType || 'tenant');
      sessionStorage.setItem('quarkshield_account_type', data.accountType || 'tenant');
      localStorage.setItem('quarkshield_customer_id', data.customerId || '');
      sessionStorage.setItem('quarkshield_customer_id', data.customerId || '');
      localStorage.setItem('quarkshield_customer_name', data.customerName || '');
      sessionStorage.setItem('quarkshield_customer_name', data.customerName || '');
      localStorage.setItem('quarkshield_license_tier', data.licenseTier || 'CORPORATE ENTERPRISE');
      sessionStorage.setItem('quarkshield_license_tier', data.licenseTier || 'CORPORATE ENTERPRISE');
      const ws = data.workspace || '';
      ['quarkshield_workspace', 'quarkshield_tenant_slug']
        .forEach(k => { try { localStorage.removeItem(k); sessionStorage.removeItem(k); } catch { /* ignore */ } });
      if (ws) {
        localStorage.setItem('quarkshield_workspace', ws);
        sessionStorage.setItem('quarkshield_workspace', ws);
        localStorage.setItem('quarkshield_tenant_slug', ws);
        sessionStorage.setItem('quarkshield_tenant_slug', ws);
      }
      setSignInSuccessMsg(`Verified ${data.role || 'User'} (${data.customerName || data.workspace || 'Workspace'}). Connecting...`);
      setTimeout(() => {
        if (data.redirectUrl && window.location.hostname !== 'localhost' && !window.location.hostname.includes('127.0.0.1')) {
          window.location.href = data.redirectUrl;
        } else {
          setShowSignInModal(false);
          setShowForceChangeModal(false);
          onLaunchConsole('dashboard', email);
        }
      }, 500);
    }
  };

  const handleSignIn = async (e: React.FormEvent) => {
    e.preventDefault();
    setSignInError(null);
    setSignInSuccessMsg(null);

    if (!loginIdentifier || !loginIdentifier.trim()) {
      setSignInError('Please enter your work email or workspace identifier.');
      return;
    }

    setIsAuthenticating(true);

    try {
      const res = await fetch('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          identifier: loginIdentifier.trim(),
          email: loginIdentifier.trim(),
          password: loginPassword,
          totpCode: login2FACode ? login2FACode.trim() : undefined,
          workspace: loginWorkspace.trim() || undefined
        })
      });

      const data = await res.json();

      if (!res.ok) {
        if (res.status === 403 && data.forcePasswordChange) {
          setForceChangeEmail(loginIdentifier.trim());
          setShowForceChangeModal(true);
          setShowSignInModal(false);
          setIsAuthenticating(false);
          return;
        }
        throw new Error(data.error || 'Authentication failed. Please check your credentials.');
      }

      if (!data.success) {
        // e.g. 200 {success:false, twoFactorRequired:true, message}
        throw new Error(data.error || data.message || 'Authentication failed.');
      }
      if (data.mustChangePassword) {
        // The login already set the session cookie; the forced change uses it.
        setForceChangeEmail(loginIdentifier.trim());
        setForceCurrentPassword(loginPassword);
        setShowForceChangeModal(true);
        setShowSignInModal(false);
        setIsAuthenticating(false);
        return;
      }
      processSignInSuccess(data, loginIdentifier.trim());
    } catch (err: any) {
      setSignInError(err.message || 'Unable to connect to authentication authority.');
    } finally {
      setIsAuthenticating(false);
    }
  };

  const handleForgotPassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setForgotError(null);
    if (!forgotEmail || !forgotEmail.trim()) {
      setForgotError('Please enter your registered email address.');
      return;
    }
    try {
      await fetch('/api/auth/forgot-password', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: forgotEmail.trim() })
      });
      setForgotSubmitted(true);
    } catch (err: any) {
      setForgotSubmitted(true);
    }
  };

  const handleForceChangePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setForceChangeError(null);
    setForceChangeSuccess(null);

    if (forceNewPassword !== forceConfirmPassword) {
      setForceChangeError('New passwords do not match.');
      return;
    }
    if (forceNewPassword.length < 8) {
      setForceChangeError('Password must be at least 8 characters long.');
      return;
    }

    try {
      const res = await fetch('/api/auth/change-password', {
        method: 'POST',
        credentials: 'include',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          currentPassword: forceCurrentPassword,
          newPassword: forceNewPassword
        })
      });

      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Failed to update temporary password.');
      }

      setForceChangeSuccess('Password successfully established! Signing you in...');
      // The change-password response carries no identity; sign in again with the
      // new password so the account type/role come from the server's login answer.
      const loginRes = await fetch('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ identifier: forceChangeEmail, password: forceNewPassword })
      });
      const loginData = await loginRes.json().catch(() => null);
      if (!loginRes.ok || !loginData?.success) {
        setForceChangeSuccess(null);
        setShowForceChangeModal(false);
        setSignInError('Password updated. Please sign in again with your new password.');
        return;
      }
      setTimeout(() => {
        processSignInSuccess(loginData, forceChangeEmail);
      }, 600);
    } catch (err: any) {
      setForceChangeError(err.message || 'Error changing password.');
    }
  };

  const handleStripeCheckout = async (e: React.FormEvent) => {
    e.preventDefault();
    setStripeError(null);
    if (!checkoutForm.companyName.trim() || !checkoutForm.email.trim()) {
      setStripeError('Please provide both your company name and corporate email address.');
      return;
    }
    setStripeLoading(true);
    try {
      const res = await fetch('/api/billing/checkout', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          tier: stripeTier,
          billingInterval: stripeBillingCycle,
          companyName: checkoutForm.companyName.trim(),
          contactName: checkoutForm.contactName.trim(),
          email: checkoutForm.email.trim()
        })
      });
      const data = await res.json();
      if (!res.ok || !data.checkoutUrl) {
        throw new Error(data.error || 'Failed to initialize Stripe checkout session.');
      }
      window.location.href = data.checkoutUrl;
    } catch (err: any) {
      setStripeError(err.message || 'Payment system error. Please try again.');
      setStripeLoading(false);
    }
  };

  // ---------------------------------------------------------
  // Site routes. The marketing site is split into separate pages; every path is
  // served index.html by the server, so the page is picked from the pathname.
  // /downloads is the binary file server, so the page lives at /download.
  // ---------------------------------------------------------
  const sitePage: SitePage = (() => {
    const p = (window.location.pathname.toLowerCase().replace(/\/+$/, '') || '/');
    return SITE_ROUTES[p] ?? 'home';
  })();
  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  useEffect(() => {
    // Old single-page anchors now live on their own pages (on load and on in-page hash links).
    const redirectLegacyAnchor = () => {
      const target = LEGACY_ANCHORS[window.location.hash.toLowerCase()];
      if (target) window.location.replace(target);
      return !!target;
    };
    if (sitePage === 'home' && redirectLegacyAnchor()) return;
    window.addEventListener('hashchange', redirectLegacyAnchor);
    const meta = PAGE_META[sitePage];
    document.title = meta.title;
    const desc = document.querySelector('meta[name="description"]');
    if (desc) desc.setAttribute('content', meta.description);
    const canonical = document.querySelector('link[rel="canonical"]');
    if (canonical) canonical.setAttribute('href', `https://quarkshield.ai${meta.path}`);
    document.body.classList.add('qs-body');
    return () => {
      window.removeEventListener('hashchange', redirectLegacyAnchor);
      document.body.classList.remove('qs-body');
    };
  }, [sitePage]);

  const gradeLetter = samplePosture?.riskGrade ?? 'B+';
  const gradeBand = gradeLetter.startsWith('A')
    ? { cls: 'safe', label: 'Low risk' }
    : gradeLetter.startsWith('B')
      ? { cls: 'medium', label: 'Moderate risk' }
      : gradeLetter.startsWith('C')
        ? { cls: 'medium', label: 'Elevated risk' }
        : { cls: 'high', label: 'High risk' };

  const openSignIn = (e: React.MouseEvent) => {
    e.preventDefault();
    setMobileNavOpen(false);
    setShowSignInModal(true);
  };
  const openSupport = (e: React.MouseEvent) => {
    e.preventDefault();
    setMobileNavOpen(false);
    openSupportPage();
  };
  const openAssessment = (interest?: string) => (e: React.MouseEvent) => {
    e.preventDefault();
    setMobileNavOpen(false);
    openAssessmentModal(interest);
  };

  // Header menus. Platform entries are capabilities of one product, and each
  // one lands on its card in the homepage "capabilities" section.
  const DOCS = 'https://quarkshield.ai/docs';
  const megaMenus: MegaMenu[] = [
    {
      id: 'platform',
      label: 'Platform',
      railTitle: 'Get started',
      rail: [
        { href: '/#how', title: 'How it works' },
        { href: '/#integrations', title: 'Integrations' },
        { href: '/#probe', title: 'Test one of your endpoints' },
        { href: '/download', title: 'Download the scanner' },
      ],
      items: PLATFORM_CAPABILITIES.map((c) => ({ href: `/#${c.id}`, title: c.title, desc: c.short, icon: c.icon, tag: c.tag })),
    },
    {
      id: 'services',
      label: 'Services',
      railTitle: 'Talk to us',
      rail: [
        { href: '#assessment-request', title: 'Request a briefing', onClick: openAssessment('Enterprise Demo') },
        { href: '#support', title: 'Contact support', onClick: openSupport },
      ],
      items: [
        { href: '#assessment-request', title: 'PQC readiness assessment', desc: 'A graded inventory and a migration roadmap', icon: <ShieldCheck />, onClick: openAssessment() },
        { href: '/#assessment', title: 'Migration planner', desc: 'Work out what to migrate first, yourself', icon: <Compass /> },
        { href: 'https://fedmitigate.com', title: 'Compliance platform (FedMitigate)', desc: 'CMMC, FedRAMP, ISO 27001 and SOC 2 in one platform', icon: <FileCheck />, external: true },
        { href: '/#government', title: 'Federal and defense', desc: 'Awardable on the Tradewinds Solutions Marketplace', icon: <Building /> },
        { href: '/pricing', title: 'MSP and partner program', desc: 'Manage many clients from one console', icon: <Users /> },
      ],
    },
    {
      id: 'resources',
      label: 'Resources',
      railTitle: 'Company',
      rail: [
        { href: '/about', title: 'About QuarkShield' },
        { href: '/careers', title: 'Careers' },
        { href: '#support', title: 'Support', onClick: openSupport },
      ],
      items: [
        { href: '/regulatory-radar', title: 'Regulatory radar', desc: 'Post-quantum mandates and their deadlines', icon: <Radio /> },
        { href: '/quantum-risk', title: 'Quantum risk calculator', desc: 'Estimate when your encryption expires', icon: <Clock /> },
        { href: '/faq', title: 'Post-quantum FAQ', desc: 'Plain answers to common questions', icon: <HelpCircle /> },
        { href: `${DOCS}/AGENTLESS_PQC_ARCHITECTURE.md`, title: 'Documentation', desc: 'Architecture and agentless scanning', icon: <BookOpen />, external: true },
        { href: `${DOCS}/QUARKSHIELD_ENTERPRISE_FEATURES_GUIDE.md`, title: 'Enterprise features guide', desc: 'What the console does, in detail', icon: <FileText />, external: true },
        { href: `${DOCS}/ENTERPRISE_AGENT_DEPLOYMENT_GUIDE.md`, title: 'Deployment guide', desc: 'Roll the agent out across a fleet', icon: <Server />, external: true },
        { href: `${DOCS}/WINDOWS_USER_GUIDE.md`, title: 'Windows user guide', desc: 'Install and scan on Windows', icon: <Laptop />, external: true },
        { href: `${DOCS}/MACOS_USER_GUIDE.md`, title: 'macOS user guide', desc: 'Install and scan on macOS', icon: <Laptop />, external: true },
        { href: `${DOCS}/LINUX_USER_GUIDE.md`, title: 'Linux user guide', desc: 'Install and scan on Linux', icon: <Terminal />, external: true },
      ],
    },
  ];
  const linkProps = (l: MenuLink) => ({
    href: l.href,
    ...(l.external ? { target: '_blank', rel: 'noopener' } : {}),
    onClick: (e: React.MouseEvent) => {
      setOpenMenu(null);
      setMobileNavOpen(false);
      l.onClick?.(e);
    },
  });

  return (
    <div className="qs-site">
      <a className="qs-skip" href="#main">Skip to content</a>

      {sitePage !== 'pilot' && (
        <a className="qs-announce" href="/pilot">
          <span className="qs-announce-text">
            <b>Find every quantum-vulnerable key in your fleet, free through June 2027.</b>{' '}
            <span className="qs-announce-sub">First {PILOT_SEATS} organizations, apply by {PILOT_APPLY_BY}.</span>
          </span>
          <span className="qs-announce-cta">Reserve a seat <span aria-hidden="true">→</span></span>
        </a>
      )}

      {/* ===================== HEADER ===================== */}
      <header className="qs-header">
        <div className="qs-wrap qs-header-inner">
          <a className="qs-logo" href="/" aria-label="QuarkShield home">
            <svg width="30" height="30" viewBox="0 0 32 32" aria-hidden="true">
              <defs>
                <linearGradient id="qs-g-logo" x1="4" y1="2" x2="28" y2="30">
                  <stop offset="0" stopColor="#2A4560" />
                  <stop offset="1" stopColor="#14263A" />
                </linearGradient>
              </defs>
              <path d="M16 2 4 7v8c0 7.2 5.1 12.9 12 15 6.9-2.1 12-7.8 12-15V7L16 2Z" fill="url(#qs-g-logo)" />
              <path d="M11 16.5 14.5 20 21 12.5" fill="none" stroke="#fff" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
            <span className="qs-wordmark">quark<i>shield</i></span>
          </a>

          <nav className="qs-nav" aria-label="Main" ref={navRef}>
            {megaMenus.map((m) => (
              <div
                key={m.id}
                className={`qs-dd ${openMenu === m.id ? 'open' : ''}`}
                onMouseEnter={() => {
                  if (menuTimeoutRef.current) clearTimeout(menuTimeoutRef.current);
                  if (openMenu !== m.id) menuPinnedRef.current = false;
                  setOpenMenu(m.id);
                }}
                onMouseLeave={() => {
                  menuTimeoutRef.current = setTimeout(() => setOpenMenu((cur) => (cur === m.id ? null : cur)), 200);
                }}
              >
                <button
                  type="button"
                  className="qs-dd-trigger"
                  aria-expanded={openMenu === m.id}
                  aria-controls={`qs-mega-${m.id}`}
                  onClick={() => {
                    if (menuTimeoutRef.current) clearTimeout(menuTimeoutRef.current);
                    const close = openMenu === m.id && menuPinnedRef.current;
                    menuPinnedRef.current = !close;
                    setOpenMenu(close ? null : m.id);
                  }}
                >
                  {m.label}
                  <svg width="12" height="12" viewBox="0 0 12 12" aria-hidden="true"><path d="M2.5 4.5 6 8l3.5-3.5" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" /></svg>
                </button>
                <div className="qs-mega" id={`qs-mega-${m.id}`}>
                  <div className="qs-wrap qs-mega-inner">
                    <div className="qs-mega-rail">
                      <div className="qs-mega-label">{m.railTitle}</div>
                      {m.rail.map((r) => (
                        <a key={r.title} className="qs-mega-rail-link" {...linkProps(r)}>{r.title}</a>
                      ))}
                      {sitePage !== 'pilot' && (
                        <a className="qs-mega-callout" href="/pilot" onClick={() => setOpenMenu(null)}>
                          <b>Pathfinder Pilot</b>
                          <span>25 endpoints at no cost through {PILOT_END}.</span>
                          <span className="qs-mega-callout-cta">Reserve a seat <span aria-hidden="true">→</span></span>
                        </a>
                      )}
                    </div>
                    <div className="qs-mega-main">
                      <div className="qs-mega-label">{m.label}</div>
                      <div className="qs-mega-grid">
                        {m.items.map((it) => (
                          <a key={it.title} className="qs-mega-item" {...linkProps(it)}>
                            <span className="qs-mega-icon" aria-hidden="true">{it.icon}</span>
                            <span>
                              <span className="qs-mega-title">{it.title}{it.tag && <>{' '}<span className="qs-tag">{it.tag}</span></>}</span>
                              <span className="qs-mega-desc">{it.desc}</span>
                            </span>
                          </a>
                        ))}
                      </div>
                    </div>
                  </div>
                </div>
              </div>
            ))}
            <a href="/pricing" aria-current={sitePage === 'pricing' ? 'page' : undefined}>Pricing</a>
          </nav>

          <div className="qs-header-actions">
            <a className="qs-signin" href="#signin" onClick={openSignIn}>Console sign in</a>
            <button type="button" className="qs-btn qs-btn-primary qs-header-cta" onClick={() => openAssessmentModal()}>
              Request assessment
            </button>
            <button
              type="button"
              className="qs-menu-btn"
              aria-label={mobileNavOpen ? 'Close menu' : 'Open menu'}
              aria-expanded={mobileNavOpen}
              aria-controls="qs-mobile-nav"
              onClick={() => setMobileNavOpen(o => !o)}
            >
              <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" aria-hidden="true">
                {mobileNavOpen ? <path d="M6 6l12 12M18 6 6 18" /> : <path d="M4 7h16M4 12h16M4 17h16" />}
              </svg>
            </button>
          </div>
        </div>

        {mobileNavOpen && (
          <nav id="qs-mobile-nav" className="qs-mobile-nav" aria-label="Mobile">
            <div className="qs-wrap">
              {megaMenus.map((m) => (
                <details key={m.id} className="qs-mobile-group">
                  <summary>{m.label}</summary>
                  {m.items.map((it) => (
                    <a key={it.title} {...linkProps(it)}>{it.title}{it.tag && <>{' '}<span className="qs-tag">{it.tag}</span></>}</a>
                  ))}
                  {m.rail.map((r) => (
                    <a key={r.title} {...linkProps(r)}>{r.title}</a>
                  ))}
                </details>
              ))}
              <a href="/pricing" aria-current={sitePage === 'pricing' ? 'page' : undefined}>Pricing</a>
              <a href="/pilot" aria-current={sitePage === 'pilot' ? 'page' : undefined}>Pathfinder Pilot</a>
              <a href="#signin" onClick={openSignIn}>Console sign in</a>
              <button
                type="button"
                className="qs-btn qs-btn-primary"
                onClick={() => { setMobileNavOpen(false); openAssessmentModal(); }}
              >
                Request assessment
              </button>
            </div>
          </nav>
        )}
      </header>

      <main id="main">
      {sitePage === 'home' && (
        <>
          {/* ===================== HERO ===================== */}
          <section className="qs-wrap qs-hero" id="platform">
            <div className="qs-hero-head">
              <div className="qs-hero-main">
                <h1>
                  Know where your cryptography is. <span>Know what breaks when quantum arrives.</span>
                </h1>
                <a className="qs-tsm" href="https://www.tradewindai.com" target="_blank" rel="noopener">
                  <img src="/tsm-awardable-badge.png" width="56" height="56" alt="" />
                  <span>
                    <b>Awardable</b> on the Tradewinds Solutions Marketplace, from the Department of War&apos;s Chief Digital and AI Office.
                    <span className="qs-tsm-go">View on Tradewinds <span aria-hidden="true">→</span> <span className="qs-tsm-note">(government login)</span></span>
                  </span>
                </a>
              </div>
              <div className="qs-hero-side">
                <p>
                  QuarkShield finds the cryptography across your servers, endpoints, certificates and cloud keys, flags what a quantum computer could break, and turns it into a migration plan your teams can execute.
                </p>
                <div className="qs-actions">
                  <a className="qs-btn qs-btn-secondary" href="#probe">Test one of your endpoints</a>
                  <a className="qs-link" href="#how">How it works →</a>
                </div>
              </div>
            </div>

            <aside className="qs-offer" aria-labelledby="qs-offer-title">
              <div className="qs-offer-value">
                <span className="qs-offer-amount">{PILOT_VALUE}</span>
                <span className="qs-offer-free">yours free</span>
                <span className="qs-offer-math">25 endpoints · 6 months · {PILOT_MONTHLY}/mo</span>
              </div>
              <div className="qs-offer-body">
                <p className="qs-offer-kicker">Pathfinder Pilot · first {PILOT_SEATS} organizations</p>
                <h2 id="qs-offer-title">Find every quantum-vulnerable key in your fleet, free through June 2027.</h2>
                <p>The Pathfinder Pilot: 25 endpoints, a full CBOM and an executive readout. First {PILOT_SEATS} organizations, apply by {PILOT_APPLY_BY}.</p>
                <div className="qs-offer-actions">
                  <button type="button" className="qs-btn qs-btn-signal" onClick={() => openAssessmentModal('Pathfinder Pilot (25 endpoints)')}>Reserve a seat <span aria-hidden="true">→</span></button>
                  <a className="qs-link qs-link-light" href="/pilot">See what&apos;s included</a>
                </div>
              </div>
            </aside>

            <div className="qs-console" aria-label="Sample QuarkShield console view">
              <div className="qs-console-bar">
                <span className="qs-dots" aria-hidden="true"><i></i><i></i><i></i></span>
                <div className="qs-console-tabs" aria-hidden="true">
                  <span className="active">Inventory</span><span>Posture</span><span>Roadmap</span><span>CBOM export</span>
                </div>
                <span className="qs-tag">SAMPLE DATA</span>
              </div>
              <div className="qs-console-body">
                <div className="qs-console-side">
                  <div className="qs-grade-row">
                    <div className={`qs-grade qs-${gradeBand.cls}`} aria-label={`Quantum risk grade ${gradeLetter}`}>{gradeLetter}</div>
                    <div>
                      <div className="qs-muted-sm">Quantum risk grade</div>
                      <div className={`qs-grade-label qs-${gradeBand.cls}`}>{gradeBand.label}</div>
                      <div className="qs-muted-sm">Sample enterprise fleet</div>
                    </div>
                  </div>
                  <div className="qs-stats">
                    <div><div className="qs-num">{(samplePosture?.totalAssets ?? 1284).toLocaleString()}</div><div className="qs-muted-sm">Assets found</div></div>
                    <div><div className="qs-num qs-high">{(samplePosture?.quantumVuln ?? 517).toLocaleString()}</div><div className="qs-muted-sm">Quantum-vulnerable</div></div>
                    <div><div className="qs-num qs-medium">{(samplePosture?.hndlExposed ?? 143).toLocaleString()}</div><div className="qs-muted-sm">HNDL exposed</div></div>
                    <div><div className="qs-num qs-safe">{(samplePosture?.pqcReady ?? 226).toLocaleString()}</div><div className="qs-muted-sm">PQC ready</div></div>
                  </div>
                </div>
                <div className="qs-console-table">
                  <table>
                    <caption className="qs-sr">Sample cryptographic inventory</caption>
                    <thead>
                      <tr><th scope="col">Asset</th><th scope="col">Algorithm</th><th scope="col">Used for</th><th scope="col">Status</th></tr>
                    </thead>
                    <tbody>
                      {SAMPLE_INVENTORY.map((r) => (
                        <tr key={r.asset}>
                          <td className="qs-mono">{r.asset}</td>
                          <td className="qs-mono">{r.algorithm}</td>
                          <td>{r.use}</td>
                          <td className={`qs-status qs-${r.status}`}>{STATUS_LABEL[r.status]}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
            <p className="qs-footnote">Findings map to NIST FIPS 203, 204 and 205, NSA CNSA 2.0 and OMB M-23-02, and export as a CycloneDX 1.6 CBOM.</p>
          </section>

          {/* ===================== TLS PROBE ===================== */}
          <section className="qs-band qs-band-white" id="probe">
            <div className="qs-wrap qs-split">
              <div className="qs-split-text">
                <h2>Check one public endpoint in a few seconds.</h2>
                <p className="qs-lead">
                  QuarkShield opens a real TLS 1.3 handshake to the host and reports whether it negotiates classical key exchange, which is open to harvest-now-decrypt-later, or hybrid post-quantum <span className="qs-mono">X25519MLKEM768</span>. No sign-up, no agent. Public internet hosts only.
                </p>
                <form
                  className="qs-probe-form"
                  onSubmit={(e) => { e.preventDefault(); runProbe(probeHostInput); }}
                >
                  <label htmlFor="probe-host">Hostname</label>
                  <div className="qs-probe-row">
                    <input
                      id="probe-host"
                      type="text"
                      value={probeHostInput}
                      onChange={(e) => setProbeHostInput(e.target.value)}
                      spellCheck={false}
                      autoCapitalize="off"
                      autoComplete="off"
                      placeholder="yourcompany.com"
                    />
                    <button type="submit" className="qs-btn qs-btn-secondary" id="probe-run" disabled={probing}>
                      {probing ? 'Probing…' : 'Run probe'}
                    </button>
                  </div>
                  <div className="qs-presets" id="probe-presets" role="group" aria-label="Example hosts">
                    {Object.keys(PROBE_PRESETS).map((h) => (
                      <button key={h} type="button" className="qs-chip" onClick={() => runProbe(h)}>{h}</button>
                    ))}
                  </div>
                </form>
              </div>

              <div className="qs-terminal" aria-live="polite">
                <div className="qs-terminal-bar"><span>tls-probe</span></div>
                <div className="qs-terminal-body term-body" ref={termBodyRef}>
                  {probeLogs.map((l, i) => (
                    <span key={i} className={`ln ${l.cls}`}>{l.text}</span>
                  ))}
                  {probing && <span className="cursor"></span>}
                  {probeVerdict && (
                    probeVerdict.pqc ? (
                      <div className="qs-verdict qs-verdict-safe">
                        <div className="qs-verdict-top"><span className="qs-pill-safe">PQC READY</span> Post-quantum key exchange</div>
                        <p>This edge negotiates <b>{probeVerdict.kx}</b>, so session keys resist harvest-now-decrypt-later. Check that the rest of your fleet matches it.</p>
                        <button type="button" className="qs-link qs-link-light" onClick={() => openAssessmentModal('HNDL Assessment')}>Audit your whole fleet →</button>
                      </div>
                    ) : (
                      <div className="qs-verdict qs-verdict-critical">
                        <div className="qs-verdict-top"><span className="qs-pill-critical">CRITICAL</span> Harvest-now-decrypt-later exposure</div>
                        <p>Classical <b>{probeVerdict.kx}</b>{probeVerdict.cert.indexOf('RSA') === 0 ? ` with an ${probeVerdict.cert} signature` : ''}. Traffic recorded today could be decrypted once a capable quantum computer exists. Fix: enable <b>X25519MLKEM768</b> hybrid key exchange and re-issue with an ML-DSA signature.</p>
                        <button type="button" className="qs-link qs-link-light" onClick={() => openAssessmentModal('HNDL Assessment')}>See your full exposure →</button>
                      </div>
                    )
                  )}
                </div>
              </div>
            </div>
          </section>

          {/* ===================== MOSCA ===================== */}
          <section className="qs-wrap qs-section qs-split" id="assessment">
            <div className="qs-split-text">
              <h2>Is the data you send today already at risk?</h2>
              <p className="qs-lead">
                Mosca's inequality estimates it: if how long your data must stay secret (X) plus how long migration takes (Y) is longer than the time until a capable quantum computer (Z), traffic recorded today can be read while it still matters.
              </p>
              <div className="qs-field-title" id="sector-label">Start from a sector benchmark</div>
              <div className="qs-sectors" role="group" aria-labelledby="sector-label">
                {SECTOR_BENCHMARKS.map((b) => (
                  <button
                    key={b.name}
                    type="button"
                    className="qs-sector"
                    aria-pressed={plannerSector.name === b.name}
                    onClick={() => selectSector(b)}
                  >
                    <span className="qs-sector-name">{b.short}</span>
                    <span className="qs-sector-meta">{b.meta}</span>
                  </button>
                ))}
              </div>
            </div>
            <div className="qs-card qs-mosca">
              <div className="qs-slider">
                <div className="qs-slider-top"><label htmlFor="mosca-x">Data shelf life (X)</label><span className="qs-mono">{sx} yrs</span></div>
                <input id="mosca-x" type="range" min="3" max="50" value={sx} onChange={(e) => setSx(+e.target.value)} />
              </div>
              <div className="qs-slider">
                <div className="qs-slider-top"><label htmlFor="mosca-y">Migration time (Y)</label><span className="qs-mono">{sy} yrs</span></div>
                <input id="mosca-y" type="range" min="1" max="10" value={sy} onChange={(e) => setSy(+e.target.value)} />
              </div>
              <div className="qs-slider">
                <div className="qs-slider-top"><label htmlFor="mosca-z">Years until a capable quantum computer (Z)</label><span className="qs-mono">{sz} yrs</span></div>
                <input id="mosca-z" type="range" min="3" max="12" value={sz} onChange={(e) => setSz(+e.target.value)} />
              </div>
              <div className="qs-mosca-result" aria-live="polite">
                <span className="qs-mono qs-ineq">{sx} + {sy} {plannerOp} {sz}</span>
                <span className={`qs-mosca-verdict ${plannerIsBad ? 'qs-high' : 'qs-safe'}`}>
                  {plannerIsBad ? 'Critical active risk' : 'Within the safe horizon'}
                </span>
                <p>
                  {plannerIsBad
                    ? `Data recorded today stays sensitive ${plannerDeficit} ${plannerDeficit === 1 ? 'year' : 'years'} past the estimated quantum horizon.`
                    : plannerDeficit === 0
                      ? 'Migration finishes exactly at the horizon, with no margin to spare.'
                      : `Migration finishes ${Math.abs(plannerDeficit)} ${Math.abs(plannerDeficit) === 1 ? 'year' : 'years'} before the horizon. A verified inventory keeps Y honest.`}
                </p>
                <button type="button" className="qs-link" onClick={() => openAssessmentModal('Migration Planning')}>Plan your migration with us →</button>
              </div>
            </div>
          </section>

          {/* ===================== HOW IT WORKS ===================== */}
          <section className="qs-band qs-band-white" id="how">
            <div className="qs-wrap qs-split">
              <div className="qs-split-text">
                <h2>An intelligence layer, not another system of record.</h2>
                <p className="qs-lead">QuarkShield reads from the PKI, KMS and endpoint tools you already run, and hands back decisions your teams can act on.</p>
              </div>
              <ol className="qs-steps">
                {HOW_STEPS.map((s, i) => (
                  <li key={s.title}>
                    <span className="qs-step-n">{String(i + 1).padStart(2, '0')}</span>
                    <div><h3>{s.title}</h3><p>{s.body}</p></div>
                  </li>
                ))}
              </ol>
            </div>
          </section>

          {/* ===================== CAPABILITIES ===================== */}
          <section className="qs-wrap qs-section" id="capabilities" aria-labelledby="cap-title">
            <h2 id="cap-title" className="qs-h2-narrow">One platform. Here is what it covers.</h2>
            <div className="qs-caps">
              {PLATFORM_CAPABILITIES.map((c) => (
                <article key={c.id} id={c.id} className="qs-cap">
                  <span className="qs-mega-icon" aria-hidden="true">{c.icon}</span>
                  <h3>{c.title}{c.tag && <>{' '}<span className="qs-tag">{c.tag}</span></>}</h3>
                  <p>{c.body}</p>
                </article>
              ))}
            </div>
            <div className="qs-integrations" id="integrations">
              <h3>Integrations</h3>
              <p>Reads key metadata from AWS KMS, Azure Key Vault and Google Cloud KMS, and transit keys and CA certificates from HashiCorp Vault. It never requests key material. Microsoft AD CS is reported by the agent on a domain-joined host. Remote Git scanning covers GitHub, GitLab and Bitbucket.</p>
            </div>
          </section>

          {/* ===================== STAKEHOLDERS ===================== */}
          <section className="qs-wrap qs-section" id="personas">
            <h2 className="qs-h2-narrow">One assessment, an answer for each person who asks.</h2>
            <div className="qs-quotes">
              {PERSONAS.map((p) => (
                <figure key={p.role}>
                  <blockquote>“{p.quote}”</blockquote>
                  <figcaption><b>{p.role}</b> · {p.gets}</figcaption>
                </figure>
              ))}
            </div>
          </section>

          {/* ===================== PRICING STRIP ===================== */}
          <section className="qs-band qs-band-white" id="pricing-strip">
            <div className="qs-wrap">
              <div className="qs-row-head">
                <h2>Plain, predictable licensing.</h2>
                <a className="qs-link" href="/pricing">Compare plans →</a>
              </div>
              <div className="qs-tiers">
                {PRICE_STRIP.map((t) => (
                  <div key={t.tier} className="qs-tier">
                    <div className="qs-tier-name">{t.tier}{t.badge && <span className="qs-tag">{t.badge}</span>}</div>
                    <div><span className="qs-price">{t.price}</span><span className="qs-muted-sm"> per month</span></div>
                    <p>{t.body}</p>
                  </div>
                ))}
              </div>
              <p className="qs-footnote">Annual billing saves about 17%. Sovereign and MSP options are on the pricing page.</p>
            </div>
          </section>

          {/* ===================== GOVERNMENT BUYERS ===================== */}
          <section className="qs-wrap qs-section" id="government" aria-labelledby="gov-title">
            <div className="qs-split">
              <div className="qs-split-text">
                <a className="qs-gov-badge" href="https://www.tradewindai.com" target="_blank" rel="noopener">
                  <img src="/tsm-awardable-badge.png" width="128" height="128" alt="Tradewinds Solutions Marketplace Awardable badge. Opens Tradewinds; viewing requires a government login." />
                </a>
                <h2 id="gov-title">Awardable on the Tradewinds Solutions Marketplace.</h2>
                <p className="qs-lead">
                  The Tradewinds Solutions Marketplace (TSM) is the Department of War&apos;s digital repository of post-competition, readily Awardable solution videos. QuarkShield was assessed through its scoring rubric and competitive procedures, and is listed under FedMitigate LLC.
                </p>
                <div className="qs-actions qs-gov-actions">
                  <button type="button" className="qs-btn qs-btn-primary" onClick={() => openAssessmentModal('Enterprise Demo')}>Request a briefing</button>
                  <a className="qs-link" href="https://www.tradewindai.com" target="_blank" rel="noopener">Find us on Tradewinds →</a>
                </div>
                <p className="qs-footnote">Viewing solution videos on Tradewinds requires a government login. Want to try it first? <a href="/pilot">Run a no-cost pilot on 25 endpoints</a>.</p>
              </div>
              <ol className="qs-steps" aria-label="How government customers buy through Tradewinds">
                {GOV_STEPS.map((s, i) => (
                  <li key={s.title}>
                    <span className="qs-step-n">{String(i + 1).padStart(2, '0')}</span>
                    <div><h3>{s.title}</h3><p>{s.body}</p></div>
                  </li>
                ))}
              </ol>
            </div>
          </section>
        </>
      )}

      {sitePage === 'pilot' && (
        <section className="qs-wrap qs-page" aria-labelledby="page-title">
          <p className="qs-kicker">Pathfinder Pilot · first {PILOT_SEATS} organizations</p>
          <h1 id="page-title">25 endpoints of QuarkShield, at no cost, through {PILOT_END}.</h1>
          <p className="qs-lead">
            Six months of Enterprise QuarkShield on up to 25 of your endpoints, January to June 2027. Get your cryptographic inventory and a migration roadmap, then decide on a paid plan with real results in hand. Open to the first {PILOT_SEATS} organizations that apply by {PILOT_APPLY_BY}. No credit card.
          </p>
          <div className="qs-actions qs-pilot-cta">
            <button type="button" className="qs-btn qs-btn-primary" onClick={() => openAssessmentModal('Pathfinder Pilot (25 endpoints)')}>Apply for the pilot</button>
            <a className="qs-link" href="/pricing">Compare paid plans →</a>
          </div>

          <dl className="qs-pilot-facts">
            <div><dt>Endpoints</dt><dd>25</dd></div>
            <div><dt>Apply by</dt><dd>{PILOT_APPLY_BY}</dd></div>
            <div><dt>Runs</dt><dd>Jan – Jun 2027</dd><dd className="qs-pilot-sub">Six months, ends {PILOT_END}</dd></div>
            <div><dt>Cost</dt><dd>$0</dd></div>
            <div><dt>Value at Enterprise rates</dt><dd>{PILOT_VALUE}</dd><dd className="qs-pilot-sub">{PILOT_MONTHLY} a month × 6</dd></div>
          </dl>

          <div className="qs-split qs-pilot-block">
            <div className="qs-split-text">
              <h2>What&apos;s included</h2>
              <p className="qs-lead">The same features as Enterprise Pro, capped at 25 endpoints.</p>
            </div>
            <ul className="qs-checklist">
              {PILOT_FEATURES.map((f) => <li key={f}>{f}</li>)}
            </ul>
          </div>

          <div className="qs-split qs-pilot-block">
            <div className="qs-split-text">
              <h2>How the pilot runs</h2>
              <p className="qs-lead">Results at set points, so you have what you need before the pilot ends.</p>
            </div>
            <ol className="qs-steps">
              {PILOT_STEPS.map((st, i) => (
                <li key={st.title}>
                  <span className="qs-step-n">{String(i + 1).padStart(2, '0')}</span>
                  <div><h3>{st.title}</h3><p>{st.body}</p></div>
                </li>
              ))}
            </ol>
          </div>

          <div className="qs-split qs-pilot-block">
            <div className="qs-split-text">
              <h2>Who it&apos;s for</h2>
              <p className="qs-lead">Federal agencies, defense contractors, critical infrastructure operators and regulated enterprises starting their post-quantum inventory.</p>
            </div>
            <ul className="qs-terms">
              <li><b>Places are limited.</b> The first {PILOT_SEATS} organizations that apply by {PILOT_APPLY_BY}, one pilot each. Apply with a work email. All onboarding happens in the first two weeks of January 2027.</li>
              <li><b>What we ask in return.</b> A named executive sponsor, a 30-minute feedback call each month, and, if the results are useful to you, permission to talk about a case study.</li>
              <li><b>Federal agencies.</b> We sign a no-cost evaluation agreement. When you&apos;re ready to buy, QuarkShield is <a href="/#government">Awardable on the Tradewinds Solutions Marketplace</a>.</li>
              <li><b>When the pilot ends.</b> Pilot licences stop on {PILOT_END}. To keep using QuarkShield after that, you subscribe to a paid plan and keep your data and setup; organizations that sign before {PILOT_END} get 20% off the first year.</li>
              <li><b>The agreement.</b> Every pilot runs under the <a href="#evaluation" onClick={(e) => { e.preventDefault(); setLegalDoc('evaluation'); }}>QuarkShield Evaluation Agreement</a>, which you accept when you apply.</li>
            </ul>
          </div>

          <div className="qs-pilot-final">
            <h2>Start with 25 endpoints.</h2>
            <button type="button" className="qs-btn qs-btn-primary" onClick={() => openAssessmentModal('Pathfinder Pilot (25 endpoints)')}>Apply for the pilot</button>
          </div>
        </section>
      )}

      {sitePage === 'pricing' && (
        <section className="qs-wrap qs-page" aria-labelledby="page-title">
          <h1 id="page-title">Pricing</h1>
          <p className="qs-lead">Every tier starts with a local, zero-exfiltration audit. Move up as you roll QuarkShield across the fleet, with no re-platforming.</p>
          <div className="bill-toggle" role="group" aria-label="Billing interval">
            <button
              aria-pressed={!isAnnualBilling}
              onClick={() => setIsAnnualBilling(false)}
            >
              Monthly
            </button>
            <button
              aria-pressed={isAnnualBilling}
              onClick={() => setIsAnnualBilling(true)}
            >
              Annual <span className="save-pill">save ~17%</span>
            </button>
          </div>

          <a className="qs-pilot-note" href="/pilot">
            <b>Pathfinder Pilot:</b> 25 endpoints of Enterprise QuarkShield free for six months, January to {PILOT_END}, worth {PILOT_VALUE}. First {PILOT_SEATS} organizations that apply by {PILOT_APPLY_BY}. <span>See the pilot →</span>
          </a>

          <div className="price-grid">
            {/* Entry Tier */}
            <div className="price-card">
              <span className="pc-tier">Entry</span>
              <div className="pc-name">PQC Assessment</div>
              <div className="pc-price">
                <span className="amt">{isAnnualBilling ? '$249' : '$300'}</span>
                <span className="per">/mo</span>
              </div>
              <div className="pc-sub">{isAnnualBilling ? 'billed annually' : ''}</div>
              <div className="pc-seats">5 endpoint licenses · unlimited local scans</div>
              <ul className="pc-feats">
                <li>
                  <svg viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="2.5"><path d="M4 10l4 4 8-8" strokeLinecap="round" strokeLinejoin="round"/></svg>
                  Executive Quantum Risk Score &amp; letter grade
                </li>
                <li>
                  <svg viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="2.5"><path d="M4 10l4 4 8-8" strokeLinecap="round" strokeLinejoin="round"/></svg>
                  CycloneDX 1.6 baseline CBOM export
                </li>
                <li>
                  <svg viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="2.5"><path d="M4 10l4 4 8-8" strokeLinecap="round" strokeLinejoin="round"/></svg>
                  Board-level PQC migration roadmap
                </li>
                <li>
                  <svg viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="2.5"><path d="M4 10l4 4 8-8" strokeLinecap="round" strokeLinejoin="round"/></svg>
                  Zero-exfiltration local audit
                </li>
              </ul>
              <button
                className="btn btn-ghost"
                onClick={() => {
                  setStripeTier('entry');
                  setStripeBillingCycle(isAnnualBilling ? 'annual' : 'monthly');
                  setStripeError(null);
                  setShowStripeModal(true);
                }}
              >
                Start assessment
              </button>
            </div>

            {/* Scale Tier */}
            <div className="price-card featured">
              <span className="pc-badge">★ Most popular</span>
              <span className="pc-tier">Scale</span>
              <div className="pc-name">Growth Fleet</div>
              <div className="pc-price">
                <span className="amt">{isAnnualBilling ? '$2,075' : '$2,500'}</span>
                <span className="per">/mo</span>
              </div>
              <div className="pc-sub">{isAnnualBilling ? 'billed annually' : ''}</div>
              <div className="pc-seats">Up to 50 monitored endpoints</div>
              <ul className="pc-feats">
                <li>
                  <svg viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="2.5"><path d="M4 10l4 4 8-8" strokeLinecap="round" strokeLinejoin="round"/></svg>
                  Cloud Fleet Central Plane &amp; tenant orchestration
                </li>
                <li>
                  <svg viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="2.5"><path d="M4 10l4 4 8-8" strokeLinecap="round" strokeLinejoin="round"/></svg>
                  Automated cryptographic drift detection
                </li>
                <li>
                  <svg viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="2.5"><path d="M4 10l4 4 8-8" strokeLinecap="round" strokeLinejoin="round"/></svg>
                  Continuous CBOM &amp; CSV export
                </li>
                <li>
                  <svg viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="2.5"><path d="M4 10l4 4 8-8" strokeLinecap="round" strokeLinejoin="round"/></svg>
                  Group enrollment for Intune / Jamf
                </li>
                <li>
                  <svg viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="2.5"><path d="M4 10l4 4 8-8" strokeLinecap="round" strokeLinejoin="round"/></svg>
                  Real-time email &amp; webhook alerts
                </li>
              </ul>
              <button
                className="btn btn-primary"
                onClick={() => {
                  setStripeTier('scale');
                  setStripeBillingCycle(isAnnualBilling ? 'annual' : 'monthly');
                  setStripeError(null);
                  setShowStripeModal(true);
                }}
              >
                Deploy Growth Fleet
              </button>
            </div>

            {/* Enterprise Tier */}
            <div className="price-card">
              <span className="pc-tier">Enterprise</span>
              <div className="pc-name">Enterprise Pro</div>
              <div className="price-price pc-price">
                <span className="amt">{isAnnualBilling ? '$8,300' : '$10,000'}</span>
                <span className="per">/mo</span>
              </div>
              <div className="pc-sub">{isAnnualBilling ? 'billed annually' : ''}</div>
              <div className="pc-seats">Up to 250 hybrid endpoints</div>
              <ul className="pc-feats">
                <li>
                  <svg viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="2.5"><path d="M4 10l4 4 8-8" strokeLinecap="round" strokeLinejoin="round"/></svg>
                  Remote Git scanner (GitHub / GitLab / Bitbucket)
                </li>
                <li>
                  <svg viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="2.5"><path d="M4 10l4 4 8-8" strokeLinecap="round" strokeLinejoin="round"/></svg>
                  Enterprise vault connectors: AWS KMS, Azure Key Vault, HashiCorp Vault, Google Cloud KMS, Microsoft AD CS (agent)
                </li>
                <li>
                  <svg viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="2.5"><path d="M4 10l4 4 8-8" strokeLinecap="round" strokeLinejoin="round"/></svg>
                  Full QS Copilot AI
                </li>
                <li>
                  <svg viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="2.5"><path d="M4 10l4 4 8-8" strokeLinecap="round" strokeLinejoin="round"/></svg>
                  Dedicated tenant subdomain &amp; isolated channel
                </li>
                <li>
                  <svg viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="2.5"><path d="M4 10l4 4 8-8" strokeLinecap="round" strokeLinejoin="round"/></svg>
                  Enterprise 2FA &amp; role-based access policies
                </li>
                <li>
                  <svg viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="2.5"><path d="M4 10l4 4 8-8" strokeLinecap="round" strokeLinejoin="round"/></svg>
                  Senior cryptographic engineering support
                </li>
              </ul>
              <button className="btn btn-ghost" onClick={() => openAssessmentModal('Enterprise Demo')}>
                Talk to sales
              </button>
            </div>
          </div>

          {/* Sovereign / data-resident deployment */}
          <div className="sov-block">
            <span className="band-eyebrow">Sovereign &amp; data-resident deployment</span>
            <h2>Run QuarkShield in your region, under your rules.</h2>
            <p className="lead">
              Dedicated, single-tenant instances for data residency and government cloud — GovCloud (FedRAMP / CNSA 2.0), EU GDPR, India DPDP and APAC. Priced annually as an instance fee plus a per-endpoint rate. OSCAL compliance evidence is included in every sovereign instance.
            </p>
            <div className="sov-grid">
              {[
                { tier: 'US Government', name: 'GovCloud Instance', fee: '$36,000', per: '$625', min: '100', driver: 'FedRAMP · CNSA 2.0 · in-boundary', feats: ['AWS GovCloud · dedicated single-tenant', 'OSCAL SSP & POA&M evidence included', 'Full QS Copilot AI', 'FedRAMP authorization on roadmap — deploy in-boundary today'] },
                { tier: 'EMEA', name: 'EU Sovereign Instance', fee: '$24,000', per: '$550', min: '50', driver: 'GDPR · EU data residency', feats: ['EU region · dedicated single-tenant', 'OSCAL / control evidence included', 'Continuous CBOM & drift detection', 'Data never leaves the region'] },
                { tier: 'APAC', name: 'APAC Sovereign Instance', fee: '$24,000', per: '$530', min: '50', driver: 'APAC data residency', feats: ['APAC region · dedicated single-tenant', 'OSCAL / control evidence included', 'Continuous CBOM & drift detection', 'Data never leaves the region'] },
                { tier: 'India', name: 'India Sovereign Instance', fee: '$15,000', per: '$360', min: '50', driver: 'DPDP Act · India residency', feats: ['India region · dedicated single-tenant', 'OSCAL / control evidence included', 'Local-market pricing', 'Data never leaves the region'] },
              ].map((s) => (
                <div className="price-card" key={s.tier}>
                  <span className="pc-tier">{s.tier}</span>
                  <div className="pc-name">{s.name}</div>
                  <div className="pc-price">
                    <span className="amt">{s.fee}</span>
                    <span className="per">/yr instance</span>
                  </div>
                  <div className="pc-sub">+ {s.per} / endpoint / yr · billed annually</div>
                  <div className="pc-seats">Minimum {s.min} endpoints<span className="pc-driver">{s.driver}</span></div>
                  <ul className="pc-feats">
                    {s.feats.map((f, i) => (
                      <li key={i}>
                        <svg viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="2.5"><path d="M4 10l4 4 8-8" strokeLinecap="round" strokeLinejoin="round"/></svg>
                        {f}
                      </li>
                    ))}
                  </ul>
                  <button className="btn btn-ghost" onClick={() => openAssessmentModal('Sovereign — ' + s.tier)}>
                    Talk to sales
                  </button>
                </div>
              ))}
            </div>
            <p className="sov-foot">
              Sovereign instances are billed annually; multi-year terms available (2-year −5%, 3-year −10%). Example: a 50-endpoint EMEA instance = $24,000 + 50 × $550 = $51,500/yr.
            </p>
          </div>

          <div className="partner-strip">
            <div>
              <span className="ps-tier">Partner ecosystem</span>
              <h3>MSP &amp; Migration Partner</h3>
              <p>Multi-tenant partner console, volume licensing and co-branded assessments for MSPs, MSSPs and consultancies.</p>
            </div>
            <button className="btn btn-ghost" onClick={() => openAssessmentModal('Enterprise Demo')}>
              Become a partner
            </button>
          </div>
        </section>
      )}

      {sitePage === 'download' && (
        <section className="qs-wrap qs-page" id="downloads" aria-labelledby="page-title" onClick={handleDownloadClick}>
        {dlToast && (
          <div role="status" style={{ position: 'fixed', bottom: '24px', left: '50%', transform: 'translateX(-50%)', zIndex: 9999, background: '#FFFFFF', border: '1px solid var(--qs-safe)', color: 'var(--qs-safe)', padding: '0.7rem 1.1rem', borderRadius: '10px', fontSize: '0.88rem', fontWeight: 600, maxWidth: '90vw' }}>
            {dlToast}
          </div>
        )}
          <h1 id="page-title">Download the scanner</h1>
          <p className="qs-lead">Standalone, code-signed binaries with no third-party agent dependencies. Deploy by hand or through Intune, Jamf, Ansible or GPO. Every build runs local-first.</p>
          <div className="dl-grid">
            <div className="dl-card">
              <div className="dl-os">
                <span className="glyph" aria-hidden="true">{OS_ICON.windows}</span>
                <div>
                  <div className="name">Windows</div>
                  <div className="plat">10 / 11 &amp; Server · x64</div>
                </div>
              </div>
              <p className="dl-desc">Authenticode-signed scanner. Audits Schannel ciphers, the certificate store, registry-installed crypto tooling, OpenSSH and PKI.</p>
              <div className="dl-actions">
                <a className="btn btn-primary btn-sm" href="/downloads/QuarkShield-Setup.exe" download style={{ textDecoration: 'none' }}>
                  Download Installer (.exe) · v{CURRENT_AGENT_VERSION}
                </a>
              </div>
              <div className="dl-alt">
                <a href="/downloads/pqc-scanner-windows-amd64.exe" style={{ color: 'inherit', textDecoration: 'none' }} download>Portable .exe · no install</a>
                {' · '}
                <a href="/downloads/pqc-scanner-windows.zip" style={{ color: 'inherit', textDecoration: 'none' }} download>CLI .zip</a>
              </div>
              {NEWER_AGENT && (
              <div className="dl-alt" style={{ marginTop: '12px', paddingTop: '10px', borderTop: '1px solid var(--line-soft)' }}>
                <span className="qs-preview-label">Preview build · v{NEWER_AGENT.version}:</span>{' '}
                <a href={`${NEWER_AGENT.base}/QuarkShield-Setup.exe`} style={{ color: 'inherit' }} download>Installer (.exe)</a>
                {' · '}
                <a href={`${NEWER_AGENT.base}/quarkshield-scanner-windows-amd64.exe`} style={{ color: 'inherit' }} download>Portable .exe</a>
              </div>
              )}
            </div>

            <div className="dl-card">
              <div className="dl-os">
                <span className="glyph" aria-hidden="true">{OS_ICON.macos}</span>
                <div>
                  <div className="name">macOS</div>
                  <div className="plat">Apple Silicon &amp; Intel</div>
                </div>
              </div>
              <p className="dl-desc">Notarized universal build. Discovers Keychain items, OpenSSH &amp; GPG keys, Homebrew OpenSSL and local developer certificates.</p>
              <div className="dl-actions">
                <a className="btn btn-primary btn-sm" href="/downloads/QuarkShield-macOS.dmg" download style={{ textDecoration: 'none' }}>
                  Download .dmg (Universal) · v{CURRENT_AGENT_VERSION}
                </a>
              </div>
              <div className="dl-alt">
                <a href="/downloads/quarkshield-scanner-macos.zip" style={{ color: 'inherit', textDecoration: 'none' }} download>Portable .zip · universal CLI</a>
              </div>
              {NEWER_AGENT && (
              <div className="dl-alt" style={{ marginTop: '12px', paddingTop: '10px', borderTop: '1px solid var(--line-soft)' }}>
                <span className="qs-preview-label">Preview build · v{NEWER_AGENT.version}:</span>{' '}
                <a href={`${NEWER_AGENT.base}/QuarkShield-macOS.dmg`} style={{ color: 'inherit' }} download>.dmg (Universal)</a>
                {' · '}
                <a href={`${NEWER_AGENT.base}/quarkshield-scanner-macos.zip`} style={{ color: 'inherit' }} download>Portable .zip</a>
              </div>
              )}
            </div>

            <div className="dl-card">
              <div className="dl-os">
                <span className="glyph" aria-hidden="true">{OS_ICON.linux}</span>
                <div>
                  <div className="name">Linux</div>
                  <div className="plat">Cloud &amp; on-prem · amd64 / arm64</div>
                </div>
              </div>
              <p className="dl-desc">Multi-distro SBOM via dpkg / rpm / apk / pacman. Audits trust stores, OpenSSL &amp; SSH config, and the kernel crypto drivers.</p>
              <div className="dl-actions">
                <a className="btn btn-primary btn-sm" href="/downloads/pqc-scanner-linux.tar.gz" download style={{ textDecoration: 'none' }}>
                  Download .tar.gz (Full Bundle) · v{CURRENT_AGENT_VERSION}
                </a>
              </div>
              <div className="dl-alt" style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
                <a href="/downloads/pqc-scanner-linux.zip" style={{ color: 'inherit', textDecoration: 'none' }} download>.zip · systemd unit · install.sh</a>
                <span style={{ fontSize: '0.76rem', color: 'var(--faint)' }}>
                  Raw binaries: <a href="/downloads/pqc-scanner-linux-amd64" style={{ color: 'var(--cyan)', textDecoration: 'none' }} download>amd64</a> · <a href="/downloads/pqc-scanner-linux-arm64" style={{ color: 'var(--cyan)', textDecoration: 'none' }} download>arm64</a>
                </span>
              </div>
              {NEWER_AGENT && (
              <div className="dl-alt" style={{ marginTop: '12px', paddingTop: '10px', borderTop: '1px solid var(--line-soft)' }}>
                <span className="qs-preview-label">Preview build · v{NEWER_AGENT.version}:</span>{' '}
                <a href={`${NEWER_AGENT.base}/quarkshield-scanner-linux.tar.gz`} style={{ color: 'inherit' }} download>.tar.gz (Full Bundle)</a>
                {' · '}
                <a href={`${NEWER_AGENT.base}/quarkshield-scanner-linux-amd64`} style={{ color: 'inherit' }} download>amd64</a>
                {' · '}
                <a href={`${NEWER_AGENT.base}/quarkshield-scanner-linux-arm64`} style={{ color: 'inherit' }} download>arm64</a>
              </div>
              )}
            </div>
          </div>

          <div className="code-block">
            <div className="cb-bar">
              <span>Quick install — Linux (CLI)</span>
              <button className="copy-btn" onClick={copyInstallCmd}>
                {isCopiedInstall ? 'Copied' : 'Copy'}
              </button>
            </div>
            <pre>
              <span className="c"># 1. Download the Linux scanner (macOS: use the .dmg above)</span>{'\n'}
              curl -fsSL https://quarkshield.ai/downloads/quarkshield-scanner-linux-amd64 -o quarkshield-scanner{'\n'}
              <span className="c"># 2. Make it executable</span>{'\n'}
              chmod +x quarkshield-scanner{'\n'}
              <span className="c"># 3. Launch the interactive dashboard (local-first, no data leaves the host)</span>{'\n'}
              ./quarkshield-scanner --server https://quarkshield.ai
            </pre>
          </div>
        </section>
      )}

      {sitePage === 'radar' && (
        <section className="qs-wrap qs-page" id="cnsa-news" aria-labelledby="page-title">
          <h1 id="page-title">Regulatory radar</h1>
          <p className="qs-lead">The CNSA 2.0 timeline and the NIST, NSA, OMB and CISA guidance behind post-quantum migration, for CISOs, suppliers and cryptographers.</p>
          <div style={{
            background: 'var(--surface)',
            border: '1px solid var(--line)',
            borderRadius: 'var(--radius)',
            padding: '24px',
            marginTop: '28px'
          }}>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '1.25rem', flexWrap: 'wrap', gap: '0.8rem' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
                <h3 style={{ margin: 0, fontSize: '1.15rem', fontWeight: 700, color: 'var(--text)' }}>
                  NSA CNSA 2.0 &amp; OMB Migration Horizon
                </h3>
              </div>
              <span style={{ fontSize: '0.78rem', color: 'var(--muted)', background: 'var(--surface-2)', border: '1px solid var(--line-soft)', padding: '0.25rem 0.65rem', borderRadius: '6px', fontFamily: 'var(--font-mono)' }}>
                NSM-10 &amp; OMB M-23-02 inventory
              </span>
            </div>

            <div style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))',
              gap: '14px'
            }}>
              {[
                {
                  year: '2025',
                  title: 'Software & Firmware Code Signing',
                  desc: 'NSA mandates CNSA 2.0 algorithms for all newly released software and firmware signing. Transition begins immediately.',
                  status: 'Active Enforcement',
                  color: 'var(--warning)'
                },
                {
                  year: '2030',
                  title: 'Cloud Gateways & Web TLS',
                  desc: 'Web browsers, edge reverse proxies, cloud endpoints, and network appliances must deploy ML-KEM/ML-DSA.',
                  status: 'Mandatory Transition',
                  color: 'var(--cyan)'
                },
                {
                  year: '2033',
                  title: 'Legacy Cryptography Phaseout',
                  desc: 'Complete elimination of traditional asymmetric algorithms (RSA-2048/4096, Diffie-Hellman, ECDSA) in National Security Systems.',
                  status: 'Full Prohibition',
                  color: 'var(--critical)'
                },
                {
                  year: '2035',
                  title: 'Complete Quantum Resilience',
                  desc: '100% of all national security assets, critical infrastructure protocols, and enterprise data encrypted with PQC standards.',
                  status: 'Permanent Benchmark',
                  color: 'var(--good)'
                }
              ].map((m, idx) => (
                <div key={idx} style={{
                  background: 'var(--surface-2)',
                  padding: '18px',
                  borderRadius: '10px',
                  border: '1px solid var(--line-soft)',
                  display: 'flex',
                  flexDirection: 'column',
                  justifyContent: 'space-between',
                  gap: '10px'
                }}>
                  <div>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '8px' }}>
                      <span style={{ fontSize: '1.6rem', fontWeight: 800, color: m.color, letterSpacing: '-0.02em', fontFamily: 'var(--font-display)' }}>
                        {m.year}
                      </span>
                      <span style={{ fontSize: '0.75rem', fontWeight: 700, textTransform: 'uppercase', color: m.color, background: 'rgba(255,255,255,0.04)', border: '1px solid currentColor', padding: '2px 6px', borderRadius: '4px', fontFamily: 'var(--font-mono)' }}>
                        {m.status}
                      </span>
                    </div>
                    <h4 style={{ margin: '0 0 6px 0', fontSize: '0.94rem', fontWeight: 700, color: 'var(--text)' }}>
                      {m.title}
                    </h4>
                    <p style={{ margin: 0, fontSize: '0.84rem', color: 'var(--muted)', lineHeight: 1.5 }}>
                      {m.desc}
                    </p>
                  </div>
                </div>
              ))}
            </div>
          </div>

          <div style={{
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fit, minmax(235px, 1fr))',
            gap: '16px',
            marginTop: '20px'
          }}>
            {[
              {
                source: 'NIST',
                tag: 'FIPS Standards',
                date: 'Aug 2024 · Active Enforcement',
                title: 'NIST Finalizes FIPS 203, 204, and 205: Global Post-Quantum Standards Released',
                summary: 'NIST has officially published the final cryptographic standards for post-quantum defense: FIPS 203 (ML-KEM / Kyber), FIPS 204 (ML-DSA / Dilithium), and FIPS 205 (SLH-DSA / SPHINCS+). Federal and enterprise IT architectures must begin transitioning legacy RSA/ECC public key algorithms immediately.',
                color: 'var(--cyan)'
              },
              {
                source: 'NSA',
                tag: 'CNSA 2.0 Mandate',
                date: 'Updated Quarterly',
                title: 'NSA CNSA 2.0 Cybersecurity Advisory: Mandatory Software & Firmware Signing Deadlines',
                summary: 'The National Security Agency (NSA) Commercial National Security Algorithm Suite 2.0 (CNSA 2.0) designates post-quantum algorithms for National Security Systems (NSS). Software and firmware code signing migration begins in 2025. Web browsers, cloud endpoints, and network boundary devices must deploy ML-KEM/ML-DSA by 2030.',
                color: 'var(--purple)'
              },
              {
                source: 'White House OMB',
                tag: 'Federal Policy',
                date: 'M-23-02 inventory',
                title: 'OMB M-23-02: Annual Inventory of Quantum-Vulnerable Cryptographic Systems',
                summary: 'OMB Memorandum M-23-02 directs federal agencies to inventory the cryptographic systems a future quantum computer could break, and to report that inventory every year. Agencies often ask their suppliers for the same data, which a CBOM provides.',
                color: 'var(--good)'
              },
              {
                source: 'CISA',
                tag: 'Threat Intel',
                date: 'Active Threat Guidance',
                title: 'CISA, NSA & NIST Joint Advisory: Mitigating "Harvest Now, Decrypt Later" (HNDL) Across TLS Endpoints',
                summary: 'Hostile nation-states are actively harvesting encrypted enterprise network communications, intellectual property, and government records over public internet circuits to decrypt once cryptanalytically relevant quantum computers arrive. Organizations are urged to deploy hybrid post-quantum key encapsulation (X25519MLKEM768) immediately.',
                color: 'var(--critical)'
              }
            ].map((advisory, idx) => (
              <div key={idx} style={{
                background: 'var(--surface)',
                border: '1px solid var(--line)',
                borderRadius: 'var(--radius)',
                padding: '20px',
                display: 'flex',
                flexDirection: 'column',
                justifyContent: 'space-between',
                gap: '12px'
              }}>
                <div>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '8px', flexWrap: 'wrap', gap: '6px' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                      <span style={{ fontSize: '0.75rem', fontWeight: 800, textTransform: 'uppercase', color: advisory.color, background: 'rgba(255,255,255,0.04)', padding: '2px 6px', borderRadius: '4px', border: '1px solid currentColor', fontFamily: 'var(--font-mono)' }}>
                        {advisory.source}
                      </span>
                      <span style={{ fontSize: '0.75rem', color: 'var(--faint)' }}>
                        • {advisory.tag}
                      </span>
                    </div>
                    <span style={{ fontSize: '0.75rem', color: 'var(--faint)', fontFamily: 'var(--font-mono)' }}>
                      {advisory.date}
                    </span>
                  </div>
                  <h4 style={{ margin: '0 0 8px 0', fontSize: '1rem', fontWeight: 700, color: 'var(--text)', lineHeight: 1.4 }}>
                    {advisory.title}
                  </h4>
                  <p style={{ margin: 0, fontSize: '0.86rem', color: 'var(--muted)', lineHeight: 1.55 }}>
                    {advisory.summary}
                  </p>
                </div>
              </div>
            ))}
          </div>
        </section>
      )}

      {sitePage === 'faq' && (
        <section className="qs-wrap qs-page qs-page-narrow" id="faq" aria-labelledby="page-title">
          <h1 id="page-title">Frequently asked questions</h1>
          <p className="qs-lead">Key discovery, our zero-exfiltration model, Shor's algorithm and what post-quantum readiness means in practice.</p>
          <div style={{ display: 'flex', flexDirection: 'column', gap: '12px', marginTop: '28px' }}>
            {[
              {
                q: 'What are "Keys" in QuarkShield, and are my private keys ever uploaded or exfiltrated?',
                a: 'In QuarkShield, "Keys" refers strictly to Cryptographic Assets discovered in the Cryptographic Bill of Materials (CBOM) inventory—such as public certificates (X.509), public key parameters (RSA moduli, ECC curve points), SSH public host keys, and TLS cryptographic cipher suites.\n\nZero-Exfiltration Guarantee: Private keys (BEGIN RSA PRIVATE KEY, BEGIN EC PRIVATE KEY, PKCS#8, seed phrases, or passphrases) are NEVER stored in our cloud, NEVER uploaded, and NEVER exfiltrated. QuarkShield operates on a local-first volatile memory inspection model. The scanner inspects files and keychains in local RAM, extracts only non-sensitive public metadata (algorithm identifier, bit length, curve name, expiration date, and issuer DN), and immediately discards working buffers. Your private keys never leave your device or network perimeter.'
              },
              {
                q: 'Are our current production keys and certificates quantum certified?',
                a: 'Almost certainly not. Over 99% of digital infrastructure in production today relies on classical asymmetric cryptography: RSA-2048/4096, ECDSA (P-256, secp256k1), and Diffie-Hellman. None of these classical primitives are quantum certified. They are mathematically vulnerable to complete factorisation and key extraction by Shor\'s algorithm on a Cryptanalytically Relevant Quantum Computer (CRQC).\n\nTrue quantum-certified algorithms are those newly standardized by NIST in August 2024: FIPS 203 (ML-KEM / Kyber) for general encryption and TLS key exchange, FIPS 204 (ML-DSA / Dilithium) for digital signatures and certificates, and FIPS 205 (SLH-DSA / SPHINCS+) for stateless hash-based signatures. The recommended industry path is Hybrid PQC (e.g., X25519MLKEM768), preserving classical FIPS 140-3 validation while resisting quantum attacks.'
              },
              {
                q: 'What is Harvest Now, Decrypt Later (HNDL) and why is it an urgent threat today?',
                a: 'Harvest Now, Decrypt Later (HNDL) is an active surveillance operation wherein adversarial nation-states intercept and record petabytes of encrypted internet and enterprise communications today. While they cannot decrypt it with classical supercomputers, they will decrypt it retroactively once a quantum computer with sufficient logical qubits comes online.\n\nIf your organization produces data with a secrecy shelf-life (X) of 10–30 years (such as healthcare records, defense IP, financial ledgers, or citizen identities), any data harvested today will be compromised before its secrecy requirement expires. This makes immediate quantum readiness an urgent operational priority.'
              },
              {
                q: 'What is a Cryptographic Bill of Materials (CBOM), and why does it matter for compliance?',
                a: 'A Cryptographic Bill of Materials (CBOM) is a standardized, machine-readable inventory of every cryptographic algorithm, key length, certificate, protocol, and trust root operating across software, firmware, and infrastructure. Similar to an SBOM for software packages, a CBOM defines cryptographic lineage and posture (CycloneDX 1.6 format).\n\nOMB M-23-02 and NSM-10 direct federal agencies to inventory their quantum-vulnerable cryptography, because organizations cannot migrate what they cannot see. A CBOM is a practical way to produce that inventory, and agencies increasingly ask their suppliers for the same evidence.'
              },
              {
                q: 'Can QuarkShield run completely air-gapped in SCIF or classified defense environments?',
                a: 'Yes. QuarkShield provides a fully self-contained offline scanner binary that requires zero outbound internet access and zero connection to external telemetry. It outputs a local JSON or CycloneDX CBOM report directly to disk, allowing defense analysts to ingest reports into isolated enclaves, SIEMs, or offline compliance auditors without touching external networks.'
              },
              {
                q: 'How does Mosca\'s Theorem (X + Y > Z) determine if an organization is already compromised?',
                a: 'Dr. Michele Mosca established the mathematical benchmark for quantum cryptographic risk: X = how many years your sensitive data must remain secret; Y = how many years it will take your organization to fully transition its systems to quantum-safe cryptography; Z = how many years until a quantum computer capable of breaking classical public-key cryptography exists.\n\nIf X + Y > Z, your organization is already in a state of compromised security because data harvested today will still be secret when quantum decryption becomes feasible. QuarkShield\'s interactive migration planner models this exact inequality for your enterprise.'
              }
            ].map((faq, idx) => {
              const isOpen = openFaqIndex === idx;
              return (
                <div key={idx} style={{
                  background: 'var(--surface)',
                  border: '1px solid var(--line)',
                  borderRadius: '12px',
                  overflow: 'hidden',
                  transition: 'all 0.2s ease'
                }}>
                  <button
                    type="button"
                    aria-expanded={isOpen}
                    className="qs-faq-q"
                    onClick={() => setOpenFaqIndex(isOpen ? null : idx)}
                    style={{
                      width: '100%',
                      padding: '16px 20px',
                      background: 'none',
                      border: 'none',
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      gap: '12px',
                      textAlign: 'left',
                      cursor: 'pointer',
                      color: 'var(--text)'
                    }}
                  >
                    <span style={{ fontSize: '0.98rem', fontWeight: 600, color: isOpen ? 'var(--cyan)' : 'var(--text)' }}>
                      {faq.q}
                    </span>
                    <span style={{ color: isOpen ? 'var(--cyan)' : 'var(--muted)', fontSize: '0.8rem' }}>
                      {isOpen ? '−' : '+'}
                    </span>
                  </button>
                  {isOpen && (
                    <div style={{
                      padding: '0 20px 20px 20px',
                      color: 'var(--muted)',
                      fontSize: '0.88rem',
                      lineHeight: 1.65,
                      borderTop: '1px solid var(--line-soft)',
                      paddingTop: '14px',
                      whiteSpace: 'pre-line'
                    }}>
                      {faq.a}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </section>
      )}

      {sitePage === 'about' && (
        <section className="qs-wrap qs-page" id="about-us" aria-labelledby="page-title">
          <h1 id="page-title">About QuarkShield</h1>
          <p className="qs-lead"><strong>QuarkShield is built by FedMitigate LLC.</strong> FedMitigate is a defense technology consultancy in the Washington, D.C. area that protects sovereign data, critical infrastructure and enterprise systems against harvest-now-decrypt-later adversaries.</p>
          <div style={{
            background: 'var(--surface)',
            border: '1px solid var(--line)',
            borderRadius: 'var(--radius)',
            padding: '28px',
            marginTop: '28px',
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fit, minmax(min(320px, 100%), 1fr))',
            gap: '28px',
            alignItems: 'center'
          }}>
            <div>
              <div style={{ color: 'var(--cyan)', fontWeight: 700, fontSize: '0.8rem', textTransform: 'uppercase', letterSpacing: '0.1em', marginBottom: '8px', fontFamily: 'var(--font-mono)' }}>
                Our Core Mission
              </div>
              <h3 style={{ fontSize: '1.4rem', fontWeight: 700, color: 'var(--text)', margin: '0 0 12px 0', lineHeight: 1.3 }}>
                Bridging Commercial Agile IT and High-Assurance Defense Cryptography
              </h3>
              <p style={{ color: 'var(--muted)', fontSize: '0.9rem', lineHeight: 1.65, margin: '0 0 12px 0' }}>
                With the finalization of NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), and FIPS 205 (SLH-DSA), global public-key cryptography has reached its greatest turning point since the invention of RSA. Classical public-key algorithms can be broken by Shor's algorithm on a cryptanalytically relevant quantum computer.
              </p>
              <p style={{ color: 'var(--muted)', fontSize: '0.9rem', lineHeight: 1.65, margin: 0 }}>
                QuarkShield solves this vulnerability by providing automated discovery, real-time quantum threat modeling, and continuous Cryptographic Bill of Materials (CBOM) orchestration without requiring kernel modifications or exposing private keys.
              </p>
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))', gap: '14px' }}>
              <div style={{ background: 'var(--surface-2)', padding: '18px', borderRadius: '10px', border: '1px solid var(--line-soft)' }}>
                <div style={{ fontSize: '1.8rem', fontWeight: 600, color: 'var(--text)', fontFamily: 'var(--font-display)' }}>100%</div>
                <div style={{ fontSize: '0.85rem', fontWeight: 600, color: 'var(--text)', marginTop: '4px' }}>Local Secret Isolation</div>
                <div style={{ fontSize: '0.76rem', color: 'var(--faint)', marginTop: '4px' }}>Zero private key exfiltration</div>
              </div>
              <div style={{ background: 'var(--surface-2)', padding: '18px', borderRadius: '10px', border: '1px solid var(--line-soft)' }}>
                <div style={{ fontSize: '1.8rem', fontWeight: 600, color: 'var(--text)', fontFamily: 'var(--font-display)' }}>CNSA 2.0</div>
                <div style={{ fontSize: '0.85rem', fontWeight: 600, color: 'var(--text)', marginTop: '4px' }}>NSA Modernization Ready</div>
                <div style={{ fontSize: '0.76rem', color: 'var(--faint)', marginTop: '4px' }}>Full 2025–2033 roadmap</div>
              </div>
              <div style={{ background: 'var(--surface-2)', padding: '18px', borderRadius: '10px', border: '1px solid var(--line-soft)' }}>
                <div style={{ fontSize: '1.8rem', fontWeight: 600, color: 'var(--text)', fontFamily: 'var(--font-display)' }}>Three tiers</div>
                <div style={{ fontSize: '0.85rem', fontWeight: 600, color: 'var(--text)', marginTop: '4px' }}>Three deployment tiers</div>
                <div style={{ fontSize: '0.76rem', color: 'var(--faint)', marginTop: '4px' }}>Probe, host and enterprise</div>
              </div>
              <div style={{ background: 'var(--surface-2)', padding: '18px', borderRadius: '10px', border: '1px solid var(--line-soft)' }}>
                <div style={{ fontSize: '1.8rem', fontWeight: 600, color: 'var(--text)', fontFamily: 'var(--font-display)' }}>Offline</div>
                <div style={{ fontSize: '0.85rem', fontWeight: 600, color: 'var(--text)', marginTop: '4px' }}>Air-gapped ready</div>
                <div style={{ fontSize: '0.76rem', color: 'var(--faint)', marginTop: '4px' }}>SCIF and offline deployments</div>
              </div>
            </div>
          </div>
        </section>
      )}

      {sitePage === 'careers' && (
        <section className="qs-wrap qs-page" id="careers" aria-labelledby="page-title">
          <h1 id="page-title">Careers</h1>
          <p className="qs-lead">We are cryptographers, kernel security engineers and distributed systems architects working on national security systems and global enterprises.</p>
          <div style={{
            background: 'var(--surface)',
            border: '1px solid var(--line)',
            borderRadius: 'var(--radius)',
            padding: '28px',
            marginTop: '28px',
            display: 'flex',
            flexDirection: 'column',
            gap: '20px'
          }}>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))', gap: '14px' }}>
              {[
                { title: 'Senior Post-Quantum Cryptographer', loc: 'Remote / D.C.', type: 'Full-Time', badge: 'Lattice Algorithms' },
                { title: 'Staff Systems & Kernel Security Engineer', loc: 'Remote (US)', type: 'Full-Time', badge: 'eBPF & Native OS' },
                { title: 'Full-Stack Security Product Engineer', loc: 'Remote (US)', type: 'Full-Time', badge: 'CBOM Analytics' },
                { title: 'Defense PQC Compliance & GRC Lead', loc: 'Washington, D.C.', type: 'Full-Time', badge: 'NSA CNSA 2.0' }
              ].map((role, rIdx) => (
                <div key={rIdx} style={{
                  background: 'var(--surface-2)',
                  border: '1px solid var(--line-soft)',
                  borderRadius: '10px',
                  padding: '16px',
                  display: 'flex',
                  flexDirection: 'column',
                  justifyContent: 'space-between',
                  gap: '8px'
                }}>
                  <div>
                    <span style={{ fontSize: '0.75rem', color: 'var(--purple)', fontFamily: 'var(--font-mono)', fontWeight: 600 }}>
                      {role.badge}
                    </span>
                    <h4 style={{ margin: '4px 0', fontSize: '0.96rem', fontWeight: 700, color: 'var(--text)' }}>
                      {role.title}
                    </h4>
                    <span style={{ fontSize: '0.78rem', color: 'var(--faint)' }}>
                      {role.loc} · {role.type}
                    </span>
                  </div>
                </div>
              ))}
            </div>

            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '14px', paddingTop: '10px', borderTop: '1px solid var(--line-soft)' }}>
              <div style={{ fontSize: '0.88rem', color: 'var(--muted)' }}>
                Explore full job descriptions, algorithm requirements, and security clearances.
              </div>
              <button
                className="btn btn-primary btn-sm"
                onClick={() => setShowCareerModal(true)}
              >
                View all open roles
              </button>
            </div>
          </div>
        </section>
      )}

      {/* ===================== FINAL CTA ===================== */}
      {sitePage !== 'pilot' && (
      <section className="qs-final">
        <div className="qs-wrap qs-final-inner">
          <h2>Start with one inventory. See your quantum exposure.</h2>
          <button type="button" className="qs-btn qs-btn-signal" onClick={() => openAssessmentModal()}>
            Request a PQC assessment
          </button>
        </div>
      </section>
      )}
      </main>

      {/* ===================== FOOTER ===================== */}
      <footer className="qs-footer">
        <div className="qs-wrap qs-footer-inner">
          <div className="qs-footer-brand">
            <a className="qs-logo" href="/" aria-label="QuarkShield home">
              <svg width="26" height="26" viewBox="0 0 32 32" aria-hidden="true">
                <path d="M16 2 4 7v8c0 7.2 5.1 12.9 12 15 6.9-2.1 12-7.8 12-15V7L16 2Z" fill="#14263A" />
                <path d="M11 16.5 14.5 20 21 12.5" fill="none" stroke="#fff" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round" />
              </svg>
              <span className="qs-wordmark">quark<i>shield</i></span>
            </a>
            <p>Post-quantum cryptography discovery and migration planning.</p>
            <a className="qs-footer-tsm" href="https://www.tradewindai.com" target="_blank" rel="noopener">
              <img src="/tsm-awardable-badge.png" width="48" height="48" alt="" />
              <span>Tradewinds Awardable<br /><span className="qs-tsm-note">Government login required</span></span>
            </a>
          </div>
          <div className="qs-footer-cols">
            <div>
              <h2>Product</h2>
              <a href="/">Platform</a>
              <a href="/#probe">TLS probe</a>
              <a href="/pricing">Pricing</a>
              <a href="/pilot">Pathfinder Pilot</a>
              <a href="/download">Downloads</a>
              <a href="/quantum-risk">Risk calculator</a>
            </div>
            <div>
              <h2>Learn</h2>
              <a href="/regulatory-radar">Regulatory radar</a>
              <a href="/faq">FAQ</a>
              <a href="https://quarkshield.ai/docs/QUARKSHIELD_ENTERPRISE_FEATURES_GUIDE.md" target="_blank" rel="noopener">Documentation</a>
              <a href="https://quarkshield.ai/docs/AGENTLESS_PQC_ARCHITECTURE.md" target="_blank" rel="noopener">Agentless PQC whitepaper</a>
              <a href="https://quarkshield.ai/docs/ENTERPRISE_AGENT_DEPLOYMENT_GUIDE.md" target="_blank" rel="noopener">Deployment guides</a>
            </div>
            <div>
              <h2>Company</h2>
              <a href="/about">About</a>
              <a href="/careers">Careers</a>
              <a href="#support" onClick={openSupport}>Support</a>
              <a href="#support" onClick={openSupport}>Contact</a>
            </div>
            <div>
              <h2>Legal</h2>
              <a href="#privacy" onClick={(e) => { e.preventDefault(); setLegalDoc('privacy'); }}>Privacy policy</a>
              <a href="#terms" onClick={(e) => { e.preventDefault(); setLegalDoc('terms'); }}>Terms of service</a>
              <a href="#evaluation" onClick={(e) => { e.preventDefault(); setLegalDoc('evaluation'); }}>Evaluation agreement</a>
              <a href="#disclosure" onClick={(e) => { e.preventDefault(); setLegalDoc('disclosure'); }}>Responsible disclosure</a>
            </div>
          </div>
          <div className="qs-footer-bottom">© 2026 QuarkShield · built by FedMitigate LLC</div>
        </div>
      </footer>

      {/* ===================== ASSESSMENT MODAL (3-STEP) ===================== */}
      {showAssessmentModal && (
        <div className="overlay open" role="dialog" aria-modal="true" onClick={(e) => {
          if (e.target === e.currentTarget) setShowAssessmentModal(false);
        }}>
          <div className="modal">
            <button className="modal-close" onClick={() => setShowAssessmentModal(false)} aria-label="Close">×</button>
            <div className="modal-head">
              <div className="steps">
                <i className={assessmentStep >= 1 ? 'done' : ''}></i>
                <i className={assessmentStep >= 2 ? 'done' : ''}></i>
                <i className={assessmentStep >= 3 ? 'done' : ''}></i>
              </div>
              <h2 className="modal-title">
                {assessmentStep === 1 && 'Request a PQC Readiness Assessment'}
                {assessmentStep === 2 && 'Where should we send it?'}
                {assessmentStep === 3 && "You're all set"}
              </h2>
              <p className="modal-desc">
                {assessmentStep === 1 && 'A concrete first step, not a sales call. Tell us what you\'re focused on.'}
                {assessmentStep === 2 && 'No account needed. We only ask what we need to scope the assessment.'}
                {assessmentStep === 3 && ''}
              </p>
            </div>

            <div className="modal-body">
              {/* STEP 1: Focus chips */}
              {assessmentStep === 1 && (
                <div>
                  {/* Live calendar booking (Cal.com) — instant alternative to the email form */}
                  <div style={{ marginBottom: '1.1rem', padding: '0.85rem 1rem', borderRadius: '10px', background: 'rgba(0, 242, 254, 0.06)', border: '1px solid rgba(0, 242, 254, 0.25)', display: 'flex', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between', gap: '0.6rem' }}>
                    <span style={{ fontSize: '0.86rem', color: 'var(--text)' }}>
                      Prefer to talk live? <strong>Book a PQC assessment slot</strong> directly on our calendar.
                    </span>
                    <button
                      type="button"
                      className="btn btn-primary btn-sm"
                      data-cal-link="sridhar-ganapati-twnjrp/pqc-assessment"
                      data-cal-config='{"layout":"month_view"}'
                      onClick={() => setShowAssessmentModal(false)}
                    >
                      📅 Book a time
                    </button>
                  </div>
                  <div style={{ textAlign: 'center', fontSize: '0.75rem', color: 'var(--muted)', margin: '0 0 0.9rem 0' }}>
                    — or tell us what you&apos;re focused on and we&apos;ll follow up by email —
                  </div>
                  <div className="chips">
                    {[
                      'PQC / Quantum Readiness',
                      'Cryptographic Inventory / CBOM',
                      'HNDL Assessment',
                      'Migration Planning',
                      'Enterprise Demo',
                      'Pathfinder Pilot (25 endpoints)',
                      'Other'
                    ].map((interest) => {
                      const on = selectedInterests.includes(interest);
                      return (
                        <button
                          key={interest}
                          type="button"
                          className="chip"
                          aria-pressed={on}
                          onClick={() => toggleInterest(interest)}
                        >
                          <span className="tick">
                            <svg viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="3">
                              <path d="M4 10l4 4 8-8" strokeLinecap="round" strokeLinejoin="round"/>
                            </svg>
                          </span>
                          {interest === 'Cryptographic Inventory / CBOM' ? 'Inventory / CBOM' : interest}
                        </button>
                      );
                    })}
                  </div>
                  <p className="email-fallback">
                    Prefer email? Send your request straight to{' '}
                    <a href="mailto:PQCA@quarkshield.ai?subject=QuarkShield%20PQC%20Assessment%20Request">
                      PQCA@quarkshield.ai
                    </a>
                  </p>
                </div>
              )}

              {/* STEP 2: Details */}
              {assessmentStep === 2 && (
                <div className="form-grid">
                  <div className={`field ${assessmentErrors.name ? 'invalid' : ''}`}>
                    <label>Name <span className="req">*</span></label>
                    <input
                      type="text"
                      placeholder="Jordan Reyes"
                      value={assessmentForm.name}
                      onChange={(e) => setAssessmentForm({ ...assessmentForm, name: e.target.value })}
                    />
                    {assessmentErrors.name && <div className="err">{assessmentErrors.name}</div>}
                  </div>

                  <div className={`field ${assessmentErrors.email ? 'invalid' : ''}`}>
                    <label>Work email <span className="req">*</span></label>
                    <input
                      type="email"
                      placeholder="jordan@acme.com"
                      value={assessmentForm.email}
                      onChange={(e) => setAssessmentForm({ ...assessmentForm, email: e.target.value })}
                    />
                    {assessmentErrors.email && <div className="err">{assessmentErrors.email}</div>}
                  </div>

                  <div className={`field fg-full ${assessmentErrors.company ? 'invalid' : ''}`}>
                    <label>Company <span className="req">*</span></label>
                    <input
                      type="text"
                      placeholder="Acme Corp"
                      value={assessmentForm.company}
                      onChange={(e) => setAssessmentForm({ ...assessmentForm, company: e.target.value })}
                    />
                    {assessmentErrors.company && <div className="err">{assessmentErrors.company}</div>}
                  </div>

                  <div className="field">
                    <label>Role</label>
                    <select
                      value={assessmentForm.role}
                      onChange={(e) => setAssessmentForm({ ...assessmentForm, role: e.target.value })}
                    >
                      <option value="">Select…</option>
                      <option>CISO / CSO</option>
                      <option>CIO / CTO</option>
                      <option>Security Architect</option>
                      <option>Security Engineering</option>
                      <option>PKI / IAM / PAM Lead</option>
                      <option>GRC / Compliance</option>
                      <option>Other</option>
                    </select>
                  </div>

                  <div className="field">
                    <label>Environment size</label>
                    <select
                      value={assessmentForm.size}
                      onChange={(e) => setAssessmentForm({ ...assessmentForm, size: e.target.value })}
                    >
                      <option value="">Select…</option>
                      <option>&lt; 250 endpoints</option>
                      <option>250–1,000</option>
                      <option>1,000–10,000</option>
                      <option>10,000+</option>
                    </select>
                  </div>

                  <div className={`field fg-full qs-agree ${assessmentErrors.agreement ? 'invalid' : ''}`}>
                    <label className="qs-agree-row">
                      <input
                        type="checkbox"
                        checked={agreementAccepted}
                        onChange={(e) => {
                          setAgreementAccepted(e.target.checked);
                          if (e.target.checked) setAssessmentErrors(({ agreement: _a, ...rest }) => rest);
                        }}
                        aria-describedby="qs-agree-detail"
                      />
                      <span>
                        I have read and agree to the{' '}
                        <a href="#evaluation" onClick={(e) => { e.preventDefault(); setLegalDoc('evaluation'); }}>QuarkShield Evaluation Agreement</a>, and I am authorized to accept it for my organization. <span className="req">*</span>
                      </span>
                    </label>
                    <p id="qs-agree-detail" className="qs-agree-detail">
                      In short: QuarkShield is licensed for internal evaluation only. Nobody in my organization, including employees, contractors and affiliates, will copy, reverse engineer, decompile or recreate its software, workflows, user interface or reports, share it with third parties, or use it to build or train a competing product.
                    </p>
                    {assessmentErrors.agreement && <div className="err">{assessmentErrors.agreement}</div>}
                  </div>
                  {assessmentErrors.form && <div className="field fg-full invalid"><div className="err" role="alert">{assessmentErrors.form}</div></div>}
                </div>
              )}

              {/* STEP 3: Confirmation */}
              {assessmentStep === 3 && (
                <div className="confirm">
                  <div className="check">
                    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
                      <path d="M5 13l4 4L19 7" strokeLinecap="round" strokeLinejoin="round"/>
                    </svg>
                  </div>
                  <h3>Assessment request received</h3>
                  <p>
                    Thanks — your request has been routed to the QuarkShield PQC Assessment team at{' '}
                    <b>PQCA@quarkshield.ai</b>. A cryptography engineer will reply to <b>{assessmentForm.email}</b> within one business day.
                  </p>
                  <div className="next-list">
                    <div className="next-item">
                      <span className="n">1</span>
                      <span>Scoping call (~20 min) to confirm environment and priorities.</span>
                    </div>
                    <div className="next-item">
                      <span className="n">2</span>
                      <span>Deploy the signed desktop scanner to a sample of hosts — zero-exfiltration, local-first.</span>
                    </div>
                    <div className="next-item">
                      <span className="n">3</span>
                      <span>Receive your CBOM, Quantum Risk Score and phased migration roadmap.</span>
                    </div>
                  </div>
                  <div className="recap">
                    <b>Company</b> {assessmentForm.company} &nbsp;·&nbsp; <b>Role</b> {assessmentForm.role || '—'} &nbsp;·&nbsp; <b>Size</b> {assessmentForm.size || '—'}
                    <br />
                    <b>Focus</b> {selectedInterests.join(', ') || 'General PQC readiness'} &nbsp;·&nbsp; <b>Benchmark</b> {plannerSector.name}
                  </div>
                </div>
              )}
            </div>

            <div className="modal-foot">
              {assessmentStep === 2 && (
                <button className="btn btn-ghost btn-sm" onClick={() => setAssessmentStep(1)}>
                  ← Back
                </button>
              )}
              <span className="step-hint">
                {assessmentStep === 1 && 'Step 1 of 3 · pick at least one'}
                {assessmentStep === 2 && 'Step 2 of 3 · your details'}
                {assessmentStep === 3 && 'Step 3 of 3 · confirmed'}
              </span>
              <span className="spacer"></span>
              {assessmentStep === 1 && (
                <button
                  className="btn btn-primary btn-sm"
                  onClick={() => {
                    if (selectedInterests.length === 0) {
                      showToast('Please select at least one area of focus.');
                      return;
                    }
                    setAssessmentStep(2);
                  }}
                >
                  Continue →
                </button>
              )}
              {assessmentStep === 2 && (
                <button
                  className="btn btn-primary btn-sm"
                  disabled={isSubmittingAssessment}
                  onClick={submitAssessment}
                >
                  {isSubmittingAssessment ? 'Submitting…' : 'Submit request →'}
                </button>
              )}
              {assessmentStep === 3 && (
                <button className="btn btn-primary btn-sm" onClick={() => setShowAssessmentModal(false)}>
                  Done
                </button>
              )}
            </div>
          </div>
        </div>
      )}

      {/* ===================== SUPPORT PAGE ===================== */}
      {showSupportModalState && (
        <div className="overlay open support-page" role="dialog" aria-modal="true" aria-label="Contact Support">
          <div className="modal">
            <button className="modal-close" onClick={closeSupportPage} aria-label="Close support">×</button>
            <div className="modal-head">
              <div className="support-brand">
                <span className="support-brand-mark">QS</span>
                <span className="support-brand-name">QuarkShield Support</span>
              </div>
              <h2 className="modal-title">Contact Support</h2>
              <p className="modal-desc">Tell us what's going on — our enterprise support desk will get back to you.</p>
            </div>
            <div className="modal-body">
              {!supportSubmitted ? (
                <div>
                  <div className="form-grid">
                    <div className={`field ${supportErrors.name ? 'invalid' : ''}`}>
                      <label>Name <span className="req">*</span></label>
                      <input
                        type="text"
                        placeholder="Jordan Reyes"
                        value={supportForm.name}
                        onChange={(e) => setSupportForm({ ...supportForm, name: e.target.value })}
                      />
                      {supportErrors.name && <div className="err">{supportErrors.name}</div>}
                    </div>
                    <div className={`field ${supportErrors.email ? 'invalid' : ''}`}>
                      <label>Work email <span className="req">*</span></label>
                      <input
                        type="email"
                        placeholder="jordan@acme.com"
                        value={supportForm.email}
                        onChange={(e) => setSupportForm({ ...supportForm, email: e.target.value })}
                      />
                      {supportErrors.email && <div className="err">{supportErrors.email}</div>}
                    </div>
                    <div className="field">
                      <label>Company</label>
                      <input
                        type="text"
                        placeholder="Acme Corp"
                        value={supportForm.company}
                        onChange={(e) => setSupportForm({ ...supportForm, company: e.target.value })}
                      />
                    </div>
                    <div className="field">
                      <label>Category</label>
                      <select
                        value={supportForm.category}
                        onChange={(e) => setSupportForm({ ...supportForm, category: e.target.value })}
                      >
                        <option>Technical issue</option>
                        <option>Billing</option>
                        <option>Licensing &amp; seats</option>
                        <option>Account &amp; access</option>
                        <option>General question</option>
                      </select>
                    </div>
                    <div className={`field fg-full ${supportErrors.subject ? 'invalid' : ''}`}>
                      <label>Subject <span className="req">*</span></label>
                      <input
                        type="text"
                        placeholder="Brief summary"
                        value={supportForm.subject}
                        onChange={(e) => setSupportForm({ ...supportForm, subject: e.target.value })}
                      />
                      {supportErrors.subject && <div className="err">{supportErrors.subject}</div>}
                    </div>
                    <div className={`field fg-full ${supportErrors.message ? 'invalid' : ''}`}>
                      <label>How can we help? <span className="req">*</span></label>
                      <textarea
                        rows={4}
                        placeholder="Describe the issue, affected hosts/tenant, and any error messages."
                        value={supportForm.message}
                        onChange={(e) => setSupportForm({ ...supportForm, message: e.target.value })}
                      />
                      {supportErrors.message && <div className="err">{supportErrors.message}</div>}
                    </div>
                  </div>
                  <p className="email-fallback">
                    Prefer email? Write to{' '}
                    <a href="mailto:support@quarkshield.ai?subject=QuarkShield%20Support%20Request">
                      support@quarkshield.ai
                    </a>
                  </p>
                </div>
              ) : (
                <div className="confirm">
                  <div className="check">
                    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
                      <path d="M5 13l4 4L19 7" strokeLinecap="round" strokeLinejoin="round"/>
                    </svg>
                  </div>
                  <h3>Support request sent</h3>
                  <p>
                    Thanks — your request has been routed to <b>support@quarkshield.ai</b>. We'll reply to{' '}
                    <b>{supportForm.email}</b> within one business day.
                  </p>
                  <div className="recap">
                    <b>Category</b> {supportForm.category} &nbsp;·&nbsp; <b>Subject</b> {supportForm.subject}
                  </div>
                </div>
              )}
            </div>
            <div className="modal-foot">
              <span className="step-hint">
                {supportSubmitted ? 'Sent ✓' : 'Routed to support@quarkshield.ai · reply within 1 business day'}
              </span>
              <span className="spacer"></span>
              {!supportSubmitted ? (
                <button
                  className="btn btn-primary btn-sm"
                  disabled={isSubmittingSupport}
                  onClick={submitSupport}
                >
                  {isSubmittingSupport ? 'Sending…' : 'Send request'}
                </button>
              ) : (
                <button className="btn btn-primary btn-sm" onClick={closeSupportPage}>
                  Close
                </button>
              )}
            </div>
          </div>
        </div>
      )}

      {/* ===================== LEGAL READER MODAL ===================== */}
      {legalDoc && (
        <div className="overlay open" role="dialog" aria-modal="true" onClick={(e) => {
          if (e.target === e.currentTarget) setLegalDoc(null);
        }}>
          <div className="modal legal-modal">
            <button className="modal-close" onClick={() => setLegalDoc(null)} aria-label="Close">×</button>
            <div className="modal-head">
              <h2 className="modal-title">
                {legalDoc === 'privacy' && 'Privacy Policy'}
                {legalDoc === 'terms' && 'Terms of Service'}
                {legalDoc === 'disclosure' && 'Responsible Disclosure'}
                {legalDoc === 'evaluation' && 'QuarkShield Evaluation Agreement'}
              </h2>
              <p className="modal-desc" style={{ fontFamily: 'var(--font-mono)', fontSize: '0.74rem' }}>
                {legalDoc === 'evaluation' ? `Version ${EVALUATION_AGREEMENT_VERSION}` : 'Last updated: 25 September 2026'}
              </p>
            </div>
            <div className="legal-body">
              {legalDoc === 'privacy' && (
                <>
                  <p>QuarkShield is built <b>local-first</b>. Cryptographic scanning runs on your own hosts, and by default the resulting Cryptographic Bill of Materials (CBOM) and scan artifacts never leave your environment. This policy explains what we do collect when you use our website, console and scanners.</p>
                  <h4>1. Information we collect</h4>
                  <ul>
                    <li><b>Account &amp; contact</b> — name, work email, company, role, and environment size you provide when requesting an assessment or creating a tenant.</li>
                    <li><b>Billing</b> — processed by Stripe. We store your subscription tier, status and customer identifiers; we never see or store full card numbers.</li>
                    <li><b>Fleet telemetry (opt-in)</b> — when you connect endpoints to the Cloud Fleet plane, we receive the metadata you choose to sync: asset counts, algorithm findings, risk grades and drift events, scoped to your tenant.</li>
                    <li><b>Site usage</b> — standard analytics (pages viewed, CTA interactions) to improve the product. No cross-site advertising trackers.</li>
                  </ul>
                  <h4>2. What stays on your host</h4>
                  <p>Raw scan output — file paths, private-key locations, certificate contents and the full CBOM — is generated and stored locally by the scanner. It is transmitted to QuarkShield only if you explicitly enable cloud sync for a tenant, and then only over TLS to your isolated tenant space.</p>
                  <h4>3. How we use information</h4>
                  <p>To provision and operate your tenant, deliver assessments, process billing, provide support, meet legal obligations, and secure the service. We do not sell personal data.</p>
                  <h4>4. Sub-processors</h4>
                  <p>We use a limited set of vetted providers (for example, cloud hosting, Stripe for payments, and transactional email). A current list is available on request.</p>
                  <h4>5. Retention</h4>
                  <p>Account and billing records are retained for the life of the subscription plus any period required by law. Synced fleet telemetry is retained per your tenant configuration and deleted on request or account closure.</p>
                  <h4>6. Your rights</h4>
                  <p>Depending on your jurisdiction you may request access, correction, export or deletion of your personal data. Contact <b>privacy@quarkshield.ai</b>.</p>
                  <h4>7. Contact</h4>
                  <p>QuarkShield (a FedMitigate product) — <b>privacy@quarkshield.ai</b></p>
                  <div className="disclaimer">◆ Provided for general information and does not constitute legal advice.</div>
                </>
              )}

              {legalDoc === 'terms' && (
                <>
                  <p>These Terms govern your access to and use of the QuarkShield website, console, scanners and related services (the "Service"). By using the Service you agree to these Terms.</p>
                  <h4>1. Accounts &amp; eligibility</h4>
                  <p>You must provide accurate information and are responsible for activity under your account and for safeguarding your credentials and 2FA. The Service is intended for business and organizational use.</p>
                  <h4>2. License</h4>
                  <p>Subject to your subscription and these Terms, we grant you a non-exclusive, non-transferable right to use the Service and to run the scanners on endpoints you own or are authorized to assess, up to your licensed endpoint count.</p>
                  <h4>3. Acceptable use</h4>
                  <ul>
                    <li>Only scan systems you own or have explicit authorization to assess.</li>
                    <li>Do not reverse engineer, resell or sublicense the Service except under a signed partner agreement.</li>
                    <li>Do not use the Service to violate law or infringe third-party rights.</li>
                  </ul>
                  <h4>4. Fees &amp; billing</h4>
                  <p>Paid tiers are billed in advance through Stripe on a monthly or annual cycle and renew automatically until cancelled. Fees are non-refundable except where required by law.</p>
                  <h4>5. Your data</h4>
                  <p>You retain all rights to your CBOM, scan output and fleet data. You grant us only the limited rights needed to operate the Service for you. See the Privacy Policy.</p>
                  <h4>6. Warranties &amp; disclaimer</h4>
                  <p>QuarkShield helps you discover and prioritize cryptographic risk but does not guarantee detection of every asset or vulnerability. The Service is provided "as is" without warranties of any kind to the maximum extent permitted by law.</p>
                  <h4>7. Limitation of liability</h4>
                  <p>To the maximum extent permitted by law, neither party is liable for indirect or consequential damages, and our aggregate liability is limited to the fees paid in the twelve months preceding the claim.</p>
                  <h4>8. Term &amp; termination</h4>
                  <p>Either party may terminate for material breach not cured within 30 days. On termination your license ends and you may export your data for 30 days.</p>
                  <h4>9. Governing law</h4>
                  <p>These Terms are governed by the laws of the State of Delaware, USA, unless a signed enterprise agreement states otherwise.</p>
                  <h4>10. Contact</h4>
                  <p><b>legal@quarkshield.ai</b></p>
                  <div className="disclaimer">◆ Provided for general information and does not constitute legal advice.</div>
                </>
              )}

              {legalDoc === 'evaluation' && (
                <>
                  <p>This Evaluation Agreement (the &quot;Agreement&quot;) is between FedMitigate LLC, maker of QuarkShield (&quot;we&quot;, &quot;us&quot;), and the organization you represent (&quot;you&quot;). It applies to any evaluation, pilot, trial, demonstration or assessment of QuarkShield, including the Pathfinder Pilot. By ticking the box and submitting the request, you accept this Agreement on behalf of your organization and confirm that you have authority to do so. If you do not have that authority, or do not agree, do not submit the request and do not use QuarkShield.</p>

                  <h4>1. Definitions</h4>
                  <p>&quot;QuarkShield&quot; means the QuarkShield scanners and agents, console, Cloud Fleet service, APIs, QS Copilot, documentation, reports, scoring and grading methods, and every part of them, including updates, together with their user interface, screens, layouts, workflows, sequence and organization (their &quot;look and feel&quot;). &quot;Your Personnel&quot; means your employees, officers, contractors, consultants, agents and affiliates, and anyone else who gets access to QuarkShield through you.</p>

                  <h4>2. Evaluation licence</h4>
                  <p>Subject to this Agreement, we grant you a limited, personal, revocable, non-exclusive, non-transferable and non-sublicensable licence to install and use QuarkShield during the evaluation period, only for your internal evaluation of whether to buy a subscription, only on systems you own or are authorized to assess, and only up to the number of endpoints we issue to you (25 for the Pathfinder Pilot). For the Pathfinder Pilot, the evaluation period ends on {PILOT_END}; for any other evaluation it ends 30 days after we issue access unless we agree otherwise in writing. QuarkShield is licensed, not sold. We reserve every right not expressly granted to you.</p>

                  <h4>3. Ownership</h4>
                  <p>We and our licensors own all right, title and interest, including all patent, copyright, trade secret, trademark and other intellectual property rights, in QuarkShield and in anything derived from it. If you or Your Personnel give us feedback or suggestions, you assign to us all rights in that feedback, and we may use it without restriction or payment. Your own data, CBOM and scan results remain yours.</p>

                  <h4>4. Restrictions</h4>
                  <p>Except as this Agreement expressly allows, you will not, and will not permit or help anyone else to, directly or indirectly:</p>
                  <ul>
                    <li>copy, reproduce or duplicate QuarkShield or any part of it, other than the installations the licence allows;</li>
                    <li>reverse engineer, decompile, disassemble, decrypt, or otherwise try to derive the source code, object code structure, algorithms, scoring models, data formats or protocols of QuarkShield, except to the extent applicable law expressly permits this despite this limitation;</li>
                    <li>modify, translate, adapt or create derivative works of QuarkShield;</li>
                    <li>copy, imitate, recreate or reproduce QuarkShield&apos;s user interface, screens, look and feel, workflows, report formats, documentation or feature set, in whole or in substantial part, in any product, service, prototype, specification or design;</li>
                    <li>use QuarkShield, or any information obtained from it, to design, build, improve, benchmark or market a product or service that competes with QuarkShield, or to train or improve any artificial-intelligence or machine-learning model;</li>
                    <li>publish or disclose benchmark, performance or comparison results about QuarkShield without our prior written consent;</li>
                    <li>take screenshots, recordings or copies of QuarkShield for anyone outside your organization, other than your own scan results;</li>
                    <li>sell, resell, rent, lease, lend, sublicense, distribute, host for others, or otherwise make QuarkShield available to any third party, or share licence keys, enrollment tokens or account credentials;</li>
                    <li>circumvent, disable or interfere with licence keys, endpoint limits, signatures, security features or other technical protections, or access QuarkShield by any means other than the ones we provide;</li>
                    <li>remove, obscure or alter any proprietary, copyright, trademark or confidentiality notice;</li>
                    <li>give access to QuarkShield to any person or organization that competes with us; or</li>
                    <li>use QuarkShield in breach of any law, or to scan any system you do not own or are not authorized to assess.</li>
                  </ul>

                  <h4>5. Your Personnel</h4>
                  <p>You will allow only Your Personnel who need it for the evaluation to access QuarkShield, and you will make sure they know and follow this Agreement. You are responsible for everything Your Personnel do with QuarkShield, and any act or omission by them that would breach this Agreement if done by you is a breach by you. You will tell us promptly if you learn of any unauthorized access, copying or use.</p>

                  <h4>6. Confidentiality</h4>
                  <p>QuarkShield, its non-public features, documentation, pricing, roadmap and the terms of the pilot are our Confidential Information. You will use it only for the evaluation, protect it with at least the care you use for your own confidential information and never less than reasonable care, and not disclose it to anyone except Your Personnel who need to know and are bound by duties of confidentiality at least as protective as this one. These obligations continue for five years after the evaluation ends, and for trade secrets, for as long as they remain trade secrets.</p>

                  <h4>7. Licence verification</h4>
                  <p>QuarkShield sends licence and usage metadata (such as licence status, endpoint count and version) to us so that we can enforce endpoint limits and the evaluation period. It does not send your raw scan output unless you enable cloud sync. On reasonable request, you will certify in writing that you are using QuarkShield in line with this Agreement.</p>

                  <h4>8. End of the evaluation</h4>
                  <p>The licence ends automatically when the evaluation period ends, and we may suspend or end it at once if you breach this Agreement. When it ends you will stop using QuarkShield, uninstall it from every system, and destroy all copies and Confidential Information in your possession, and on request confirm this in writing. To keep using QuarkShield you must subscribe to a paid plan. Sections 3 to 6 and 8 to 13 survive the end of this Agreement.</p>

                  <h4>9. Remedies</h4>
                  <p>A breach of sections 3, 4, 5 or 6 would cause us irreparable harm for which money damages would not be an adequate remedy. In addition to any other remedy, we are entitled to seek an injunction or other equitable relief to stop or prevent such a breach, without having to post a bond where the law allows. If we bring an action to enforce those sections and prevail, you will pay our reasonable attorneys&apos; fees and costs. The limitation of liability in section 11 does not apply to your breach of those sections.</p>

                  <h4>10. No warranty</h4>
                  <p>QuarkShield is provided for evaluation &quot;as is&quot; and &quot;as available&quot;, without warranties of any kind, express or implied, including merchantability, fitness for a particular purpose and non-infringement, to the maximum extent permitted by law. It may not detect every cryptographic asset or risk.</p>

                  <h4>11. Limitation of liability</h4>
                  <p>To the maximum extent permitted by law, we are not liable for any indirect, incidental, special, consequential or punitive damages, or for lost profits, revenue or data, and our total liability arising out of this Agreement is limited to one hundred U.S. dollars (US$100).</p>

                  <h4>12. Export and compliance</h4>
                  <p>You will comply with all applicable export control and sanctions laws, and will not export, re-export or give access to QuarkShield in breach of them.</p>

                  <h4>13. General</h4>
                  <p>This Agreement is governed by the laws of the State of Delaware, USA, without regard to its conflict-of-laws rules, and the state and federal courts in Delaware have exclusive jurisdiction, except that we may seek injunctive relief in any court of competent jurisdiction. If any provision is held unenforceable, it will be enforced to the maximum extent permitted and the rest of this Agreement remains in effect. You may not assign this Agreement without our written consent. Our failure to enforce a provision is not a waiver. This Agreement, together with our Terms of Service, is the entire agreement about the evaluation; if they conflict, this Agreement governs. Your use of QuarkShield after the evaluation under a paid subscription is governed by that subscription&apos;s terms.</p>

                  <h4>14. U.S. Government users</h4>
                  <p>If you are an agency of the U.S. Government, a no-cost evaluation agreement signed by both parties governs where it conflicts with this Agreement, and any term that federal law does not allow a Government agency to accept does not apply to you. QuarkShield is commercial computer software provided with only the rights set out in this Agreement.</p>

                  <h4>15. Record of acceptance</h4>
                  <p>When you submit a request, we record your name, work email, organization, the version of this Agreement you accepted, and the date, time, IP address and browser of the submission, as evidence of acceptance.</p>

                  <h4>Contact</h4>
                  <p>FedMitigate LLC · <b>legal@quarkshield.ai</b></p>
                </>
              )}

              {legalDoc === 'disclosure' && (
                <>
                  <p>Security is core to what QuarkShield does. We welcome reports from researchers and will work with you in good faith to verify and fix valid issues.</p>
                  <h4>Scope</h4>
                  <ul>
                    <li><b>quarkshield.ai</b> and tenant subdomains <b>*.quarkshield.ai</b></li>
                    <li>The QuarkShield console and Cloud Fleet APIs</li>
                    <li>The signed desktop / host scanners and enrollment agent</li>
                  </ul>
                  <h4>How to report</h4>
                  <p>Email <b>security@quarkshield.ai</b> with steps to reproduce, affected components and any proof-of-concept. For sensitive findings, request our PGP key in your first message and we will provide it for encrypted follow-up.</p>
                  <h4>Safe harbor</h4>
                  <p>If you make a good-faith effort to comply with this policy, we will not pursue legal action against you for your research. Act in good faith, avoid privacy violations and service disruption, and only interact with accounts you own or have permission to test.</p>
                  <h4>What to expect</h4>
                  <ul>
                    <li>Acknowledgement within <b>3 business days</b>.</li>
                    <li>Initial triage and severity assessment within <b>10 business days</b>.</li>
                    <li>Coordinated remediation timelines based on severity, with credit if you wish.</li>
                  </ul>
                  <h4>Out of scope</h4>
                  <ul>
                    <li>Denial-of-service and volumetric testing</li>
                    <li>Social engineering, phishing and physical attacks</li>
                    <li>Automated scanner output without a demonstrated, exploitable impact</li>
                  </ul>
                  <h4>Recognition</h4>
                  <p>With your permission we credit valid reports in our security acknowledgements. Contact: <b>security@quarkshield.ai</b></p>
                  <div className="disclaimer">◆ Provided for general information and does not constitute legal advice.</div>
                </>
              )}
            </div>
            <div className="modal-foot">
              <span className="step-hint">QuarkShield · a FedMitigate product</span>
              <span className="spacer"></span>
              <button className="btn btn-primary btn-sm" onClick={() => setLegalDoc(null)}>
                Close
              </button>
            </div>
          </div>
        </div>
      )}

      {/* ===================== SIGN-IN MODAL ===================== */}
      {showSignInModal && (
        <div style={{
          position: 'fixed',
          top: 0,
          left: 0,
          right: 0,
          bottom: 0,
          background: 'rgba(0, 0, 0, 0.75)',
          backdropFilter: 'blur(8px)',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          zIndex: 2000,
          padding: '1.5rem'
        }}>
          <div style={{
            background: 'var(--surface-2)',
            maxWidth: '480px',
            width: '100%',
            borderRadius: '14px',
            border: '1px solid var(--line)',
            boxShadow: '0 24px 60px rgba(0, 0, 0, 0.85)',
            display: 'flex',
            flexDirection: 'column',
            overflow: 'hidden'
          }}>
            <div style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              padding: '1.25rem 1.5rem',
              borderBottom: '1px solid var(--line-soft)'
            }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
                <span className="wordmark" style={{ fontSize: '1.4rem' }}><b>quark</b><i>shield</i></span>
                <span style={{ fontSize: '0.85rem', color: 'var(--muted)', fontWeight: 600 }}>| Console Sign In</span>
              </div>
              <button
                onClick={() => {
                  setShowSignInModal(false);
                  setSignInError(null);
                }}
                style={{ background: 'none', border: 'none', color: 'var(--faint)', cursor: 'pointer' }}
              >
                <X size={20} />
              </button>
            </div>

            <form onSubmit={handleSignIn} autoComplete="off" style={{ padding: '1.5rem', display: 'flex', flexDirection: 'column', gap: '1.1rem' }}>
              {signInError && (
                <div style={{
                  padding: '0.75rem 1rem',
                  borderRadius: '8px',
                  background: 'rgba(251, 90, 118, 0.15)',
                  border: '1px solid rgba(251, 90, 118, 0.3)',
                  color: 'var(--critical)',
                  fontSize: '0.85rem'
                }}>
                  {signInError}
                </div>
              )}

              {signInSuccessMsg && (
                <div style={{
                  padding: '0.75rem 1rem',
                  borderRadius: '8px',
                  background: 'rgba(52, 211, 153, 0.15)',
                  border: '1px solid rgba(52, 211, 153, 0.3)',
                  color: 'var(--good)',
                  fontSize: '0.85rem'
                }}>
                  {signInSuccessMsg}
                </div>
              )}

              <div className="field">
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '6px' }}>
                  <label style={{ margin: 0 }}>Work Email or Account Identifier</label>
                </div>
                <input
                  type="text"
                  placeholder="name@company.com"
                  value={loginIdentifier}
                  onChange={(e) => {
                    setLoginIdentifier(e.target.value);
                    if (signInError) setSignInError(null);
                  }}
                  autoComplete="off"
                  required
                />
              </div>

              <div className="field">
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '6px' }}>
                  <label style={{ margin: 0 }}>Password</label>
                  <button
                    type="button"
                    onClick={() => {
                      setShowSignInModal(false);
                      setShowForgotPasswordModal(true);
                    }}
                    style={{
                      background: 'none',
                      border: 'none',
                      padding: 0,
                      color: 'var(--cyan)',
                      fontSize: '0.76rem',
                      cursor: 'pointer'
                    }}
                  >
                    Forgot password?
                  </button>
                </div>
                <div style={{ position: 'relative' }}>
                  <input
                    type={showPassword ? 'text' : 'password'}
                    placeholder="••••••••••••"
                    value={loginPassword}
                    onChange={(e) => setLoginPassword(e.target.value)}
                    autoComplete="new-password"
                    style={{ paddingRight: '2.5rem' }}
                    required
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword(!showPassword)}
                    style={{
                      position: 'absolute',
                      right: '0.75rem',
                      top: '50%',
                      transform: 'translateY(-50%)',
                      background: 'none',
                      border: 'none',
                      color: 'var(--muted)',
                      cursor: 'pointer'
                    }}
                  >
                    {showPassword ? <EyeOff size={16} /> : <Eye size={16} />}
                  </button>
                </div>
              </div>

              <div className="field">
                <label>Workspace Domain (Optional)</label>
                <input
                  type="text"
                  placeholder="your-workspace (leave blank for auto-routing)"
                  value={loginWorkspace}
                  onChange={(e) => setLoginWorkspace(e.target.value)}
                />
              </div>

              <div className="field">
                <label>2FA / TOTP Code (Optional)</label>
                <input
                  type="text"
                  placeholder="6-digit authenticator code (if enabled)"
                  value={login2FACode}
                  onChange={(e) => setLogin2FACode(e.target.value)}
                  maxLength={6}
                />
              </div>

              <button
                type="submit"
                className="btn btn-primary"
                disabled={isAuthenticating}
                style={{ width: '100%', justifyContent: 'center', marginTop: '0.5rem' }}
              >
                {isAuthenticating ? 'Authenticating...' : 'Sign In to Console →'}
              </button>
            </form>
          </div>
        </div>
      )}

      {/* ===================== FORGOT PASSWORD MODAL ===================== */}
      {showForgotPasswordModal && (
        <div style={{
          position: 'fixed',
          top: 0,
          left: 0,
          right: 0,
          bottom: 0,
          background: 'rgba(0, 0, 0, 0.75)',
          backdropFilter: 'blur(8px)',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          zIndex: 2000,
          padding: '1.5rem'
        }}>
          <div style={{
            background: 'var(--surface-2)',
            maxWidth: '460px',
            width: '100%',
            borderRadius: '14px',
            border: '1px solid var(--line)',
            boxShadow: '0 24px 60px rgba(0, 0, 0, 0.85)',
            display: 'flex',
            flexDirection: 'column',
            overflow: 'hidden'
          }}>
            <div style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              padding: '1.25rem 1.5rem',
              borderBottom: '1px solid var(--line-soft)'
            }}>
              <h3 style={{ margin: 0, fontSize: '1.1rem' }}>Reset Console Password</h3>
              <button
                onClick={() => {
                  setShowForgotPasswordModal(false);
                  setForgotSubmitted(false);
                  setShowSignInModal(true);
                }}
                style={{ background: 'none', border: 'none', color: 'var(--faint)', cursor: 'pointer' }}
              >
                <X size={20} />
              </button>
            </div>
            <div style={{ padding: '1.5rem' }}>
              {forgotSubmitted ? (
                <div style={{ textAlign: 'center' }}>
                  <p style={{ color: 'var(--good)', marginBottom: '1.5rem' }}>
                    If an account exists for {forgotEmail}, a secure reset link has been dispatched.
                  </p>
                  <button
                    className="btn btn-primary btn-sm"
                    onClick={() => {
                      setShowForgotPasswordModal(false);
                      setForgotSubmitted(false);
                      setShowSignInModal(true);
                    }}
                  >
                    Back to Sign In
                  </button>
                </div>
              ) : (
                <form onSubmit={handleForgotPassword} style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
                  <p style={{ color: 'var(--muted)', fontSize: '0.88rem' }}>
                    Enter your work email address to receive password reset instructions.
                  </p>
                  {forgotError && <div style={{ color: 'var(--critical)', fontSize: '0.85rem' }}>{forgotError}</div>}
                  <div className="field">
                    <label>Work Email</label>
                    <input
                      type="email"
                      placeholder="admin@company.com"
                      value={forgotEmail}
                      onChange={(e) => setForgotEmail(e.target.value)}
                      required
                    />
                  </div>
                  <button type="submit" className="btn btn-primary" style={{ width: '100%', justifyContent: 'center' }}>
                    Send Reset Link
                  </button>
                </form>
              )}
            </div>
          </div>
        </div>
      )}

      {/* ===================== FORCE CHANGE PASSWORD MODAL ===================== */}
      {showForceChangeModal && (
        <div style={{
          position: 'fixed',
          top: 0,
          left: 0,
          right: 0,
          bottom: 0,
          background: 'rgba(0, 0, 0, 0.85)',
          backdropFilter: 'blur(8px)',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          zIndex: 2000,
          padding: '1.5rem'
        }}>
          <div style={{
            background: 'var(--surface-2)',
            maxWidth: '480px',
            width: '100%',
            borderRadius: '14px',
            border: '1px solid var(--purple-line)',
            boxShadow: '0 24px 60px rgba(0, 0, 0, 0.85)',
            padding: '1.5rem'
          }}>
            <h3 style={{ margin: '0 0 0.5rem 0', fontSize: '1.15rem' }}>Set Permanent Password</h3>
            <p style={{ color: 'var(--muted)', fontSize: '0.88rem', marginBottom: '1.25rem' }}>
              Your account was provisioned with a temporary password. Please set a secure permanent password to continue.
            </p>

            {forceChangeError && (
              <div style={{ padding: '0.65rem', background: 'rgba(251,90,118,0.15)', color: 'var(--critical)', borderRadius: '8px', fontSize: '0.85rem', marginBottom: '1rem' }}>
                {forceChangeError}
              </div>
            )}
            {forceChangeSuccess && (
              <div style={{ padding: '0.65rem', background: 'rgba(52,211,153,0.15)', color: 'var(--good)', borderRadius: '8px', fontSize: '0.85rem', marginBottom: '1rem' }}>
                {forceChangeSuccess}
              </div>
            )}

            <form onSubmit={handleForceChangePassword} style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
              <div className="field">
                <label>Current Temporary Password</label>
                <div style={{ position: 'relative' }}>
                  <input
                    type={showForceCurrent ? 'text' : 'password'}
                    value={forceCurrentPassword}
                    onChange={(e) => setForceCurrentPassword(e.target.value)}
                    required
                  />
                  <button
                    type="button"
                    onClick={() => setShowForceCurrent(!showForceCurrent)}
                    style={{ position: 'absolute', right: '0.75rem', top: '50%', transform: 'translateY(-50%)', background: 'none', border: 'none', color: 'var(--muted)', cursor: 'pointer' }}
                  >
                    {showForceCurrent ? <EyeOff size={16} /> : <Eye size={16} />}
                  </button>
                </div>
              </div>

              <div className="field">
                <label>New Permanent Password (min. 8 characters)</label>
                <div style={{ position: 'relative' }}>
                  <input
                    type={showForceNew ? 'text' : 'password'}
                    value={forceNewPassword}
                    onChange={(e) => setForceNewPassword(e.target.value)}
                    required
                  />
                  <button
                    type="button"
                    onClick={() => setShowForceNew(!showForceNew)}
                    style={{ position: 'absolute', right: '0.75rem', top: '50%', transform: 'translateY(-50%)', background: 'none', border: 'none', color: 'var(--muted)', cursor: 'pointer' }}
                  >
                    {showForceNew ? <EyeOff size={16} /> : <Eye size={16} />}
                  </button>
                </div>
              </div>

              <div className="field">
                <label>Confirm Permanent Password</label>
                <div style={{ position: 'relative' }}>
                  <input
                    type={showForceConfirm ? 'text' : 'password'}
                    value={forceConfirmPassword}
                    onChange={(e) => setForceConfirmPassword(e.target.value)}
                    required
                  />
                  <button
                    type="button"
                    onClick={() => setShowForceConfirm(!showForceConfirm)}
                    style={{ position: 'absolute', right: '0.75rem', top: '50%', transform: 'translateY(-50%)', background: 'none', border: 'none', color: 'var(--muted)', cursor: 'pointer' }}
                  >
                    {showForceConfirm ? <EyeOff size={16} /> : <Eye size={16} />}
                  </button>
                </div>
              </div>

              <button type="submit" className="btn btn-primary" style={{ width: '100%', justifyContent: 'center', marginTop: '0.5rem' }}>
                Update Password &amp; Launch Console →
              </button>
            </form>
          </div>
        </div>
      )}

      {/* ===================== STRIPE CHECKOUT MODAL ===================== */}
      {showStripeModal && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label="Subscribe to Plan"
          style={{
            position: 'fixed',
            top: 0,
            left: 0,
            right: 0,
            bottom: 0,
            background: 'rgba(0, 0, 0, 0.75)',
            backdropFilter: 'blur(8px)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            zIndex: 2000,
            padding: '1.5rem'
          }}
          onClick={() => setShowStripeModal(false)}
        >
          <div
            onClick={(e) => e.stopPropagation()}
            style={{
              background: 'var(--surface-2)',
              maxWidth: '500px',
              width: '100%',
              borderRadius: '14px',
              border: '1px solid var(--line)',
              boxShadow: '0 24px 60px rgba(0, 0, 0, 0.85)',
              display: 'flex',
              flexDirection: 'column',
              overflow: 'hidden'
            }}
          >
            <div style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              padding: '1.25rem 1.5rem',
              borderBottom: '1px solid var(--line-soft)'
            }}>
              <h3 style={{ margin: 0, fontSize: '1.15rem' }}>
                Subscribe to {stripeTier === 'entry' ? 'PQC Assessment' : stripeTier === 'scale' ? 'Growth Fleet' : 'Enterprise Pro'}
              </h3>
              <button
                onClick={() => setShowStripeModal(false)}
                style={{ background: 'none', border: 'none', color: 'var(--faint)', cursor: 'pointer' }}
              >
                <X size={20} />
              </button>
            </div>
            <form onSubmit={handleStripeCheckout} style={{ padding: '1.5rem', display: 'flex', flexDirection: 'column', gap: '1rem' }}>
              <div style={{ background: 'var(--surface)', padding: '0.85rem', borderRadius: '8px', fontSize: '0.88rem' }}>
                <b>Plan:</b> {stripeTier.toUpperCase()} &nbsp;·&nbsp;
                <b>Billing:</b> {stripeBillingCycle === 'annual' ? 'Annual (~17% savings)' : 'Monthly'} &nbsp;·&nbsp;
                <b>Price:</b> {stripeTier === 'entry' ? (stripeBillingCycle === 'annual' ? '$249/mo' : '$300/mo') : stripeTier === 'scale' ? (stripeBillingCycle === 'annual' ? '$2,075/mo' : '$2,500/mo') : (stripeBillingCycle === 'annual' ? '$8,300/mo' : '$10,000/mo')}
              </div>
              {stripeError && (
                <div style={{
                  padding: '0.75rem',
                  borderRadius: '6px',
                  background: 'rgba(239, 68, 68, 0.12)',
                  border: '1px solid var(--critical)',
                  color: '#f87171',
                  fontSize: '0.85rem'
                }}>
                  {stripeError}
                </div>
              )}
              <div className="field">
                <label>Company / Organization Name <span className="req">*</span></label>
                <input
                  type="text"
                  required
                  placeholder="e.g. Acme Aerospace Corp"
                  value={checkoutForm.companyName}
                  onChange={(e) => setCheckoutForm(prev => ({ ...prev, companyName: e.target.value }))}
                />
              </div>
              <div className="field">
                <label>Contact Name</label>
                <input
                  type="text"
                  placeholder="e.g. Jane Doe"
                  value={checkoutForm.contactName}
                  onChange={(e) => setCheckoutForm(prev => ({ ...prev, contactName: e.target.value }))}
                />
              </div>
              <div className="field">
                <label>Corporate Email (Billing &amp; Super Admin) <span className="req">*</span></label>
                <input
                  type="email"
                  required
                  placeholder="admin@acme.com"
                  value={checkoutForm.email}
                  onChange={(e) => setCheckoutForm(prev => ({ ...prev, email: e.target.value }))}
                />
              </div>

              <div style={{
                fontSize: '0.78rem',
                color: 'var(--muted)',
                lineHeight: 1.5,
                background: 'rgba(0, 242, 254, 0.04)',
                border: '1px solid rgba(0, 242, 254, 0.15)',
                borderRadius: '6px',
                padding: '0.65rem 0.85rem'
              }}>
                🔒 You will be redirected to Stripe's PCI-DSS Level 1 compliant checkout to finalize your payment securely. Your QuarkShield tenant and license keys will be provisioned immediately.
              </div>

              <button
                type="submit"
                disabled={stripeLoading}
                className="btn btn-primary"
                style={{
                  width: '100%',
                  justifyContent: 'center',
                  padding: '0.85rem',
                  fontWeight: 700,
                  fontSize: '0.95rem'
                }}
              >
                {stripeLoading ? (
                  <>
                    <RefreshCw size={16} className="spin" style={{ animation: 'spin 1s linear infinite' }} /> Connecting to Stripe...
                  </>
                ) : (
                  <>
                    <Lock size={16} /> Proceed to Stripe Checkout <ArrowRight size={16} />
                  </>
                )}
              </button>
            </form>
          </div>
        </div>
      )}

      {/* Careers & Research Positions Modal */}
      {showCareerModal && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label="QuarkShield Careers & Research"
          style={{
            position: 'fixed',
            inset: 0,
            zIndex: 9999,
            backgroundColor: 'rgba(4, 7, 14, 0.82)',
            backdropFilter: 'blur(12px)',
            WebkitBackdropFilter: 'blur(12px)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            padding: '1.25rem'
          }}
          onClick={(e) => {
            if (e.target === e.currentTarget) setShowCareerModal(false);
          }}
        >
          <div
            className="glass-panel"
            style={{
              width: '100%',
              maxWidth: '920px',
              maxHeight: '90vh',
              background: 'linear-gradient(180deg, #0d1322 0%, #080c16 100%)',
              border: '1px solid rgba(168, 85, 247, 0.35)',
              borderRadius: '16px',
              display: 'flex',
              flexDirection: 'column',
              boxShadow: '0 25px 60px rgba(0, 0, 0, 0.8), 0 0 40px rgba(168, 85, 247, 0.15)',
              overflow: 'hidden'
            }}
          >
            {/* Modal Header */}
            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                padding: '1.5rem 1.75rem',
                borderBottom: '1px solid rgba(255, 255, 255, 0.08)',
                background: 'rgba(15, 23, 42, 0.6)'
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.85rem' }}>
                <div
                  style={{
                    width: '40px',
                    height: '40px',
                    borderRadius: '10px',
                    background: 'linear-gradient(135deg, rgba(168, 85, 247, 0.25) 0%, rgba(127, 0, 255, 0.35) 100%)',
                    border: '1px solid rgba(168, 85, 247, 0.5)',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    color: '#c084fc'
                  }}
                >
                  <Briefcase size={22} />
                </div>
                <div>
                  <h3 style={{ margin: 0, fontSize: '1.35rem', fontWeight: 800, color: '#ffffff', letterSpacing: '-0.015em' }}>
                    Careers &amp; Applied Cryptography Research
                  </h3>
                  <p style={{ margin: 0, fontSize: '0.86rem', color: 'var(--text-secondary)', marginTop: '0.2rem' }}>
                    Join our team safeguarding national defense systems and enterprise infrastructure against quantum decryption.
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setShowCareerModal(false)}
                aria-label="Close careers modal"
                style={{
                  background: 'rgba(255, 255, 255, 0.06)',
                  border: '1px solid rgba(255, 255, 255, 0.12)',
                  borderRadius: '8px',
                  color: 'var(--text-muted)',
                  cursor: 'pointer',
                  padding: '0.5rem',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  transition: 'all 0.15s ease'
                }}
              >
                <X size={18} />
              </button>
            </div>

            {/* Modal Body: Scrollable Job Listings */}
            <div
              style={{
                padding: '1.75rem',
                overflowY: 'auto',
                display: 'flex',
                flexDirection: 'column',
                gap: '1.5rem',
                maxHeight: 'calc(90vh - 160px)'
              }}
            >
              {[
                {
                  title: 'Senior Post-Quantum Cryptographer',
                  dept: 'Core Cryptography & Lattice Algorithms',
                  loc: 'Remote (Global) / Hybrid D.C.',
                  type: 'Full-Time',
                  color: '#a855f7',
                  summary: 'Lead algorithm verification, hybrid KEM/DSA protocol design, and hardware-accelerated lattice implementations across our scanner engine and SaaS control plane.',
                  tags: ['NIST FIPS 203 (ML-KEM)', 'FIPS 204 (ML-DSA)', 'FIPS 205 (SLH-DSA)', 'Constant-Time C/Go/Rust', 'Lattice Cryptanalysis'],
                  responsibilities: [
                    'Implement and optimize production-grade ML-KEM and ML-DSA implementations resistant to cache-timing and microarchitectural side-channel attacks.',
                    'Direct the integration of hybrid PQC key exchange schemes (X25519+Kyber/ML-KEM) within enterprise TLS 1.3 and SSH tunnels.',
                    'Collaborate with defense standards bodies and NIST post-quantum standardization committees.'
                  ],
                  applyEmail: 'mailto:careers@quarkshield.ai?subject=Application:%20Senior%20Post-Quantum%20Cryptographer'
                },
                {
                  title: 'Staff Systems & Kernel Security Engineer',
                  dept: 'Endpoint Agent & Native OS Architecture',
                  loc: 'Remote (US/Defense Authorized)',
                  type: 'Full-Time',
                  color: '#c084fc',
                  summary: 'Architect native OS cryptographic store discovery across Windows CryptoAPI/CNG, macOS Keychain/CryptoKit, and Linux NSS/eBPF runtime inspection engines.',
                  tags: ['Windows CNG/CAPI', 'macOS CryptoKit/Security.framework', 'Linux eBPF / OpenSSL 3.x', 'Go & Rust Systems', 'Air-Gapped Daemons'],
                  responsibilities: [
                    'Develop low-overhead, memory-safe agent daemons that discover and inventory private key stores, certificates, and TLS sessions.',
                    'Implement high-throughput kernel event filtering with eBPF and native OS audit hooks for real-time cryptographic posture tracking.',
                    'Ensure zero-crash reliability, strict CPU cap compliance (< 2%), and air-gapped PKI enclave compatibility.'
                  ],
                  applyEmail: 'mailto:careers@quarkshield.ai?subject=Application:%20Staff%20Systems%20%26%20Kernel%20Security%20Engineer'
                },
                {
                  title: 'Full-Stack Security Product Engineer',
                  dept: 'Cloud Platform & Real-Time Visualization',
                  loc: 'Remote (US)',
                  type: 'Full-Time',
                  color: '#38bdf8',
                  summary: 'Build real-time cryptographic BOM (CBOM) visualization graphs, fleet posture analytics, isolated tenant Kubernetes pods, and enterprise RBAC workflows.',
                  tags: ['TypeScript / React', 'Node.js / Express', 'PostgreSQL / Timescale', 'Docker & Kubernetes', 'D3.js / Topology Graphs'],
                  responsibilities: [
                    'Architect reactive, low-latency UI interfaces for visualizing thousands of enterprise cryptographic endpoints and certificates.',
                    'Develop isolated tenant pod provisioning engines, customer SSO integrations (SAML/OIDC), and secure audit log streaming.',
                    'Design automated CycloneDX 1.6 CBOM and NIST SP 800-227 compliance report generators.'
                  ],
                  applyEmail: 'mailto:careers@quarkshield.ai?subject=Application:%20Full-Stack%20Security%20Product%20Engineer'
                },
                {
                  title: 'Defense PQC Compliance & GRC Lead',
                  dept: 'Defense & Regulatory Architecture',
                  loc: 'Washington, D.C. / Remote (US Citizen)',
                  type: 'Full-Time',
                  color: '#fbbf24',
                  summary: 'Align QuarkShield capabilities with NSA CNSA 2.0 milestones, NIST SP 800-171/227, DoD Zero Trust directives, FedRAMP High, and CMMC 2.0 requirements.',
                  tags: ['NSA CNSA 2.0', 'NIST SP 800-171/227', 'CMMC 2.0 Level 3', 'DoD Zero Trust Portfolio', 'FIPS 140-3 CAVP/CMVP'],
                  responsibilities: [
                    'Translate federal directives (OMB M-23-02, NSM-10) and defense procurement mandates into technical assessment criteria in our scanning rules engine.',
                    'Support defense prime contractors and public sector customers with quantum transition roadmaps, risk assessments, and compliance audits.',
                    'Author technical compliance whitepapers and speak at cybersecurity and defense standards conferences.'
                  ],
                  applyEmail: 'mailto:careers@quarkshield.ai?subject=Application:%20Defense%20PQC%20Compliance%20%26%20GRC%20Lead'
                }
              ].map((job, idx) => (
                <div
                  key={idx}
                  style={{
                    background: 'rgba(15, 23, 42, 0.55)',
                    border: '1px solid rgba(255, 255, 255, 0.09)',
                    borderRadius: '12px',
                    padding: '1.5rem',
                    display: 'flex',
                    flexDirection: 'column',
                    gap: '1rem'
                  }}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', flexWrap: 'wrap', gap: '0.75rem' }}>
                    <div>
                      <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem', flexWrap: 'wrap', marginBottom: '0.35rem' }}>
                        <h4 style={{ margin: 0, fontSize: '1.18rem', fontWeight: 800, color: '#ffffff' }}>
                          {job.title}
                        </h4>
                        <span style={{ fontSize: '0.74rem', padding: '0.2rem 0.6rem', borderRadius: '50px', background: `${job.color}20`, color: job.color, fontWeight: 700, border: `1px solid ${job.color}40` }}>
                          {job.type}
                        </span>
                      </div>
                      <div style={{ fontSize: '0.84rem', color: 'var(--text-muted)', display: 'flex', alignItems: 'center', gap: '0.85rem', flexWrap: 'wrap' }}>
                        <span>{job.dept}</span>
                        <span>•</span>
                        <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.25rem' }}>
                          <MapPin size={13} /> {job.loc}
                        </span>
                      </div>
                    </div>
                    <a
                      href={job.applyEmail}
                      style={{
                        background: `linear-gradient(135deg, ${job.color}30 0%, ${job.color}15 100%)`,
                        border: `1px solid ${job.color}60`,
                        color: '#ffffff',
                        padding: '0.55rem 1.15rem',
                        borderRadius: '7px',
                        fontSize: '0.85rem',
                        fontWeight: 700,
                        textDecoration: 'none',
                        display: 'inline-flex',
                        alignItems: 'center',
                        gap: '0.4rem',
                        transition: 'all 0.15s ease'
                      }}
                    >
                      Apply for Role <ArrowUpRight size={14} />
                    </a>
                  </div>

                  <p style={{ margin: 0, fontSize: '0.9rem', color: 'var(--text-secondary)', lineHeight: 1.6 }}>
                    {job.summary}
                  </p>

                  <div>
                    <div style={{ fontSize: '0.8rem', fontWeight: 700, color: '#ffffff', textTransform: 'uppercase', letterSpacing: '0.04em', marginBottom: '0.5rem' }}>
                      Key Responsibilities &amp; Focus
                    </div>
                    <ul style={{ margin: 0, paddingLeft: '1.2rem', display: 'flex', flexDirection: 'column', gap: '0.35rem', fontSize: '0.85rem', color: 'var(--text-secondary)' }}>
                      {job.responsibilities.map((resp, rIdx) => (
                        <li key={rIdx} style={{ lineHeight: 1.55 }}>{resp}</li>
                      ))}
                    </ul>
                  </div>

                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.45rem', paddingTop: '0.25rem' }}>
                    {job.tags.map((tag, tIdx) => (
                      <span
                        key={tIdx}
                        style={{
                          fontSize: '0.74rem',
                          fontFamily: 'var(--font-mono)',
                          padding: '0.25rem 0.55rem',
                          borderRadius: '4px',
                          background: 'rgba(255, 255, 255, 0.05)',
                          color: '#e2e8f0',
                          border: '1px solid rgba(255, 255, 255, 0.08)'
                        }}
                      >
                        {tag}
                      </span>
                    ))}
                  </div>
                </div>
              ))}
            </div>

            {/* Modal Footer */}
            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                padding: '1.15rem 1.75rem',
                borderTop: '1px solid rgba(255, 255, 255, 0.08)',
                background: 'rgba(15, 23, 42, 0.85)',
                flexWrap: 'wrap',
                gap: '1rem'
              }}
            >
              <div style={{ fontSize: '0.84rem', color: 'var(--text-secondary)' }}>
                Don't see your specific role? Reach out to <a href="mailto:careers@quarkshield.ai" style={{ color: 'var(--accent-cyan)', textDecoration: 'none', fontWeight: 600 }}>careers@quarkshield.ai</a> with your background and research.
              </div>
              <button
                type="button"
                onClick={() => setShowCareerModal(false)}
                style={{
                  background: 'rgba(255, 255, 255, 0.08)',
                  border: '1px solid rgba(255, 255, 255, 0.15)',
                  color: '#ffffff',
                  padding: '0.5rem 1.25rem',
                  borderRadius: '6px',
                  fontSize: '0.85rem',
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

      {/* Floating Toast Notification */}
      {toastMessage && (
        <div style={{
          position: 'fixed',
          left: '50%',
          bottom: '28px',
          transform: 'translateX(-50%)',
          background: 'var(--surface-2)',
          color: 'var(--text)',
          border: '1px solid var(--line)',
          borderRadius: '10px',
          padding: '12px 18px',
          fontSize: '0.88rem',
          zIndex: 3000,
          boxShadow: '0 18px 40px -18px rgba(0,0,0,0.8)'
        }}>
          {toastMessage}
        </div>
      )}

      {/* Help & Feedback Float */}
      <div className="qs-help">
        <HelpFeedbackWidget />
      </div>
    </div>
  );
};

export default LandingPage;
