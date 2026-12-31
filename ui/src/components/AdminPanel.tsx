import React, { useState, useEffect, useMemo, useRef } from 'react';
import { ClmLicenseToggle, ClmLicenseDetailsButton, ClmLicenseDialog, ClmLicenseView, ClmPlanDefaults } from './ClmLicenseCell';
import { 
  Activity, 
  Users, 
  Database,
  ShieldAlert,
  Layers,
  Globe,
  Download,
  RefreshCw,
  Lock,
  Unlock,
  Search,
  ChevronUp,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  Trash2,
  AlertTriangle,
  Key,
  Copy,
  Check,
  CheckCircle2,
  Building,
  ShieldCheck,
  ExternalLink,
  Plus,
  X,
  LogOut,
  UserPlus,
  Mail,
  Phone,
  MapPin,
  CreditCard,
  Send,
  Clock,
  Laptop,
  Monitor,
  Server,
  Cpu,
  Eye,
  EyeOff,
  Shield,
  FileText
} from 'lucide-react';
import { TenantUserManagement } from './TenantUserManagement';
import { TenantAggregate } from '../lib/supportScope';

export interface PlatformOperator {
  id: string;
  name: string;
  email: string;
  role: 'root_admin' | 'secops_lead' | 'support_engineer' | 'compliance_auditor';
  roleDisplayName: string;
  status: 'active' | 'suspended';
  mfaEnforced: boolean;
  mfaType: 'Hardware Security Key (YubiKey)' | 'FIDO2 / WebAuthn' | 'TOTP Authenticator';
  accessScope: string;
  lastLogin: string;
  lastIp: string;
  createdAt: string;
  isRootOwner?: boolean;
}

// The operator roster is loaded from /api/admin/operators. No names or emails are
// shipped in the bundle.
export const DEFAULT_PLATFORM_OPERATORS: PlatformOperator[] = [];

export interface EnrolledMachine {
  id: string;
  hostname: string;
  os: string;
  arch: string;
  ip: string;
  agentVersion?: string;
  status: 'online' | 'offline';
  riskLevel: 'critical' | 'high' | 'medium' | 'low' | 'secure';
  quantumRiskScore: number;
  assetCount?: number;
  vulnerableCount?: number;
  lastSeen: string;
  createdAt?: string;
  tenantName?: string;
  licenseKey?: string;
  groupName?: string;
}

export interface LicenseInfo {
  id: string;
  licenseKey: string;
  tenantName: string;
  customerId?: string;
  contactEmail?: string;
  contactName?: string;
  tier: 'partner' | 'corporate' | 'corp';
  durationDays: number;
  seats: number;
  status: 'active' | 'expired' | 'revoked';
  expiresAt: string;
  createdAt: string;
}

function getSanitizedPrefix(email: string): string {
  const clean = email.toLowerCase().trim();

  const parts = email.split('@');
  const username = parts[0].toLowerCase().replace(/[^a-z0-9]/g, '');
  return username;
}

interface ClientStats {
  name: string;
  appPort: number;
  dbPort: number;
  status: 'active' | 'offline';
  userCount: number;
  assetCount: number;
  subscription_tier?: string;
  mca_limit?: number;
  anthropic_api_key?: string;
}

interface ClientInfo {
  name: string;
  displayName?: string;
  customerId?: string;
  appPort: number;
  dbPort: number;
  status: 'active' | 'offline' | 'pending_licensing';
  subscriptionTier?: string;
  mcaLimit?: number;
  planAddons?: string[];
  userCount?: number;
  assetCount?: number;
  contactName?: string;
  adminEmail?: string;
  phone?: string;
  address?: string;
  city?: string;
  state?: string;
  country?: string;
  postalCode?: string;
  accountType?: 'corporate' | 'partner';
  stripePaymentLink?: string;
  stripePaymentStatus?: string;
  createdAt: string;
}

interface UserInfo {
  id: string;
  email: string;
  role: string;
  email_verified: boolean;
  cmdb_enabled: boolean;
  playbook_enabled?: boolean;
  web3_enabled?: boolean;
  row_locked: boolean;
  last_login: string | null;
  created_at: string;
  company?: string;
}

interface AdminPanelProps {
  currentUserEmail?: string;
  onLogout?: () => void;
  initialSubTab?: 'onboarding' | 'registry' | 'licenses' | 'api_keys' | 'users' | 'analytics' | 'platform_sbom';
  onMirrorTenant?: (tenantSlug: string) => void;
}

export const AdminPanel: React.FC<AdminPanelProps> = ({ currentUserEmail, onLogout, initialSubTab = 'registry', onMirrorTenant }) => {
  const [clients, setClients] = useState<ClientInfo[]>([]);
  const [clientStats, setClientStats] = useState<{ [name: string]: ClientStats }>({});
  const [users, setUsers] = useState<UserInfo[]>([]);
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const [activeSubTab, setActiveSubTab] = useState<'onboarding' | 'registry' | 'licenses' | 'api_keys' | 'users' | 'analytics' | 'platform_sbom'>(initialSubTab);

  // Platform Operators (Super Admin User Registry) State
  // Operators are loaded from the API only. They are never persisted to web storage
  // (the roster is PII and must not outlive the session on a shared browser).
  const [operators, setOperators] = useState<PlatformOperator[]>(DEFAULT_PLATFORM_OPERATORS);
  try { localStorage.removeItem('quarkshield_platform_operators'); } catch { /* ignore */ }

  const saveOperators = (newOps: PlatformOperator[]) => {
    setOperators(newOps);
  };

  const [operatorSearch, setOperatorSearch] = useState('');
  const [operatorRoleFilter, setOperatorRoleFilter] = useState<'all' | 'root_admin' | 'secops_lead' | 'support_engineer' | 'compliance_auditor'>('all');
  const [showAddOperatorModal, setShowAddOperatorModal] = useState(false);
  const [newOpName, setNewOpName] = useState('');
  const [newOpEmail, setNewOpEmail] = useState('');
  const [newOpRole, setNewOpRole] = useState<'root_admin' | 'secops_lead' | 'support_engineer' | 'compliance_auditor'>('support_engineer');
  const [newOpMfaType, setNewOpMfaType] = useState<'Hardware Security Key (YubiKey)' | 'FIDO2 / WebAuthn' | 'TOTP Authenticator'>('TOTP Authenticator');
  const [operatorToDelete, setOperatorToDelete] = useState<PlatformOperator | null>(null);
  const [operatorToReset2FA, setOperatorToReset2FA] = useState<PlatformOperator | null>(null);
  const [opToast, setOpToast] = useState<string | null>(null);

  // ---- Super-admin 2FA (TOTP) self-enrolment ----
  // The /api/2fa/* routes act on the logged-in account (admin_users for a superadmin or
  // operator session), so the console enrols its own second factor with the same real
  // flow the tenant portal uses: setup -> QR -> verify -> one-time recovery codes.
  const [show2faModal, setShow2faModal] = useState(false);
  const [twoFaEnabled, setTwoFaEnabled] = useState<boolean | null>(null);
  const [totpSetup, setTotpSetup] = useState<{ qrDataUrl: string; secret: string } | null>(null);
  const [totpLoading, setTotpLoading] = useState(false);
  const [totpError, setTotpError] = useState<string | null>(null);
  const [totpCode, setTotpCode] = useState('');
  const [totpRecoveryCodes, setTotpRecoveryCodes] = useState<string[] | null>(null);
  const [totpSuccess, setTotpSuccess] = useState(false);
  const [disablingTwoFa, setDisablingTwoFa] = useState(false);

  const fetchTwoFaStatus = async () => {
    try {
      const res = await fetch('/api/2fa/status');
      const data: any = await res.json().catch(() => null);
      if (res.ok && data) setTwoFaEnabled(!!data.enabled);
    } catch { /* leave status unknown */ }
  };

  const startAdminTotpSetup = async () => {
    setTotpLoading(true); setTotpError(null); setTotpRecoveryCodes(null); setTotpSuccess(false);
    try {
      const res = await fetch('/api/2fa/setup', {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}'
      });
      const data: any = await res.json().catch(() => null);
      if (!res.ok || !data?.success) throw new Error(data?.error || 'Could not start two-factor setup. Please try again.');
      setTotpSetup({ qrDataUrl: data.qrDataUrl, secret: data.secret });
    } catch (err: any) {
      setTotpError(err.message || 'Could not start two-factor setup.');
    } finally { setTotpLoading(false); }
  };

  const submitAdminTotpVerify = async () => {
    if (totpCode.length !== 6) { setTotpError('Enter the 6-digit code from your authenticator app.'); return; }
    setTotpLoading(true); setTotpError(null);
    try {
      const res = await fetch('/api/2fa/verify', {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ code: totpCode })
      });
      const data: any = await res.json().catch(() => null);
      if (!res.ok || !data?.success) throw new Error(data?.error || 'Invalid code. Try again.');
      setTotpRecoveryCodes(Array.isArray(data.recoveryCodes) ? data.recoveryCodes : null);
      setTotpSuccess(true); setTwoFaEnabled(true); setTotpCode('');
    } catch (err: any) {
      setTotpError(err.message || 'Invalid code. Try again.');
    } finally { setTotpLoading(false); }
  };

  const submitAdminTotpDisable = async () => {
    if (totpCode.length !== 6) { setTotpError('Enter your current 6-digit code to disable 2FA.'); return; }
    setTotpLoading(true); setTotpError(null);
    try {
      const res = await fetch('/api/2fa/disable', {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ code: totpCode })
      });
      const data: any = await res.json().catch(() => null);
      if (!res.ok || !data?.success) throw new Error(data?.error || 'Invalid code.');
      setTwoFaEnabled(false); setDisablingTwoFa(false); setTotpCode('');
      setTotpSetup(null); setTotpRecoveryCodes(null); setTotpSuccess(false);
    } catch (err: any) {
      setTotpError(err.message || 'Invalid code.');
    } finally { setTotpLoading(false); }
  };

  const closeTwoFaModal = () => {
    setShow2faModal(false); setTotpSetup(null); setTotpError(null);
    setTotpRecoveryCodes(null); setTotpSuccess(false); setTotpCode(''); setDisablingTwoFa(false);
  };

  // Load current 2FA status once on mount.
  useEffect(() => { fetchTwoFaStatus(); /* eslint-disable-next-line react-hooks/exhaustive-deps */ }, []);
  // When the enrol modal opens: re-check status if unknown, else auto-fetch the QR/secret
  // if 2FA is not yet enabled so the code is ready without an extra click.
  useEffect(() => {
    if (!show2faModal) return;
    if (twoFaEnabled === null) { fetchTwoFaStatus(); return; }
    if (twoFaEnabled === false && !totpSetup && !totpLoading && !totpSuccess) startAdminTotpSetup();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [show2faModal, twoFaEnabled]);

  // Eye toggle for Resend API Key
  const [showResendKey, setShowResendKey] = useState(false);

  // Temporary Password Notice Modal for Operator Invite / Password Reset
  const [showPasswordNoticeModal, setShowPasswordNoticeModal] = useState(false);
  const [noticeTempPassword, setNoticeTempPassword] = useState('');
  const [noticeRecipient, setNoticeRecipient] = useState('');
  const [noticeType, setNoticeType] = useState<'invite' | 'reset'>('invite');
  const [copiedNoticePassword, setCopiedNoticePassword] = useState(false);

  // Fetch Operators from live database
  const fetchOperators = async () => {
    try {
      const res = await fetch('/api/admin/operators');
      if (res.ok) {
        const data = await res.json();
        if (Array.isArray(data)) setOperators(data);
      }
    } catch (err) {
      console.warn('Failed to load operators from backend, using cached state:', err);
    }
  };

  useEffect(() => {
    fetchOperators();
    fetchMailSettings();
    fetchAiSettings();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Selected Tenant for Diagnostic Support Mirror in Registry Tab
  const [mirrorSelectedSlug, setMirrorSelectedSlug] = useState<string>('');

  const handleAddOperator = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newOpEmail.trim() || !newOpName.trim()) return;

    const roleNameMap: Record<string, string> = {
      root_admin: 'Root Master Administrator',
      secops_lead: 'Platform SecOps Lead',
      support_engineer: 'Tier-3 Support Escalations',
      compliance_auditor: 'SOC2 / FedRAMP Auditor'
    };

    const scopeMap: Record<string, string> = {
      root_admin: 'Global Control Plane • Infrastructure & License Authority • Cluster Root',
      secops_lead: 'PQC Algorithm Governance • FIPS 203/204 Handshake Telemetry • Key Audit',
      support_engineer: 'Support Mirror Diagnostics • Fleet Sync Telemetry • License Health',
      compliance_auditor: 'Read-Only Control Plane Audit • Cryptographic Inventory Verification'
    };

    try {
      const res = await fetch('/api/admin/operators/invite', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: newOpName.trim(),
          email: newOpEmail.trim().toLowerCase(),
          role: newOpRole,
          mfaType: newOpMfaType
        })
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Failed to invite operator');
      }

      setNoticeTempPassword(data.password || '');
      setNoticeRecipient(newOpEmail.trim().toLowerCase());
      setNoticeType('invite');
      setShowPasswordNoticeModal(true);

      await fetchOperators();
      setNewOpName('');
      setNewOpEmail('');
      setShowAddOperatorModal(false);
      setOpToast(`Platform operator ${newOpEmail.trim()} invited. Temporary password emailed from Support@quarkshield.ai.`);
      setTimeout(() => setOpToast(null), 5000);
    } catch (err: any) {
      // Do not fabricate an operator row when the API call fails.
      setOpToast(`Could not invite operator: ${err.message || 'server unavailable'}.`);
      setTimeout(() => setOpToast(null), 6000);
    }
  };

  const handleResetOperatorPassword = async (op: PlatformOperator) => {
    if (!window.confirm(`Generate a new temporary password for operator ${op.email}? A temporary password will be dispatched from Support@quarkshield.ai and mandatory password change will be enforced on login.`)) {
      return;
    }
    try {
      const res = await fetch(`/api/admin/operators/${op.id}/reset-password`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' }
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Failed to reset operator password');
      }

      setNoticeTempPassword(data.password || '');
      setNoticeRecipient(op.email);
      setNoticeType('reset');
      setShowPasswordNoticeModal(true);

      await fetchOperators();
      setOpToast(`Password reset for ${op.email}. Dispatched from Support@quarkshield.ai.`);
      setTimeout(() => setOpToast(null), 5000);
    } catch (err: any) {
      alert(`Password Reset Error: ${err.message}`);
    }
  };

  const handleToggleOperatorStatus = (id: string) => {
    const updated = operators.map(op => {
      if (op.id === id) {
        if (op.isRootOwner) return op;
        const nextStatus: 'active' | 'suspended' = op.status === 'active' ? 'suspended' : 'active';
        return { ...op, status: nextStatus };
      }
      return op;
    });
    saveOperators(updated);
    setOpToast('Operator status updated.');
    setTimeout(() => setOpToast(null), 3000);
  };

  const handleChangeOperatorRole = (id: string, newRole: 'root_admin' | 'secops_lead' | 'support_engineer' | 'compliance_auditor') => {
    const roleNameMap: Record<string, string> = {
      root_admin: 'Root Master Administrator',
      secops_lead: 'Platform SecOps Lead',
      support_engineer: 'Tier-3 Support Escalations',
      compliance_auditor: 'SOC2 / FedRAMP Auditor'
    };
    const scopeMap: Record<string, string> = {
      root_admin: 'Global Control Plane • Infrastructure & License Authority • Cluster Root',
      secops_lead: 'PQC Algorithm Governance • FIPS 203/204 Handshake Telemetry • Key Audit',
      support_engineer: 'Support Mirror Diagnostics • Fleet Sync Telemetry • License Health',
      compliance_auditor: 'Read-Only Control Plane Audit • Cryptographic Inventory Verification'
    };
    const updated = operators.map(op => {
      if (op.id === id) {
        return {
          ...op,
          role: newRole,
          roleDisplayName: roleNameMap[newRole] || op.roleDisplayName,
          accessScope: scopeMap[newRole] || op.accessScope
        };
      }
      return op;
    });
    saveOperators(updated);
    setOpToast('Operator role updated.');
    setTimeout(() => setOpToast(null), 3000);
  };

  const handleConfirmReset2FA = () => {
    if (!operatorToReset2FA) return;
    setOpToast(`Emergency 2FA reset token generated for ${operatorToReset2FA.email}. Prompted on next sign-in.`);
    setOperatorToReset2FA(null);
    setTimeout(() => setOpToast(null), 4000);
  };

  const handleConfirmDeleteOperator = () => {
    if (!operatorToDelete) return;
    if (operatorToDelete.isRootOwner) return;
    const updated = operators.filter(op => op.id !== operatorToDelete.id);
    saveOperators(updated);
    setOpToast(`Operator ${operatorToDelete.email} removed from control plane.`);
    setOperatorToDelete(null);
    setTimeout(() => setOpToast(null), 4000);
  };

  // Table Map-Style Pan State & Handlers
  const tableContainerRef = useRef<HTMLDivElement>(null);
  const [isPanning, setIsPanning] = useState(false);
  const [panStartX, setPanStartX] = useState(0);
  const [panScrollLeft, setPanScrollLeft] = useState(0);

  const handleTableMouseDown = (e: React.MouseEvent<HTMLDivElement>) => {
    const target = e.target as HTMLElement;
    if (['INPUT', 'BUTTON', 'SELECT', 'A', 'TEXTAREA'].includes(target.tagName) || target.closest('button') || target.closest('a') || target.closest('input') || target.closest('select')) {
      return;
    }
    if (!tableContainerRef.current) return;
    setIsPanning(true);
    setPanStartX(e.pageX - tableContainerRef.current.offsetLeft);
    setPanScrollLeft(tableContainerRef.current.scrollLeft);
  };

  const handleTableMouseMove = (e: React.MouseEvent<HTMLDivElement>) => {
    if (!isPanning || !tableContainerRef.current) return;
    e.preventDefault();
    const x = e.pageX - tableContainerRef.current.offsetLeft;
    const walk = (x - panStartX) * 1.5;
    tableContainerRef.current.scrollLeft = panScrollLeft - walk;
  };

  const handleTableMouseUpOrLeave = () => {
    setIsPanning(false);
  };

  const panTable = (direction: 'left' | 'right') => {
    if (!tableContainerRef.current) return;
    const distance = 400;
    tableContainerRef.current.scrollBy({
      left: direction === 'left' ? -distance : distance,
      behavior: 'smooth'
    });
  };

  useEffect(() => {
    if (initialSubTab) {
      setActiveSubTab(initialSubTab);
    }
  }, [initialSubTab]);
  const [analyticsData, setAnalyticsData] = useState<{
    crawlerStats: { name: string; hits: number; lastActive: string | Date }[];
    referrerStats: { source: string; hits: number }[];
    directGeoStats?: { country: string; region: string; hits: number }[];
    auditReport: {
      titlePresent: boolean;
      titleValue: string;
      descriptionPresent: boolean;
      descriptionValue: string;
      openGraphPresent: boolean;
      twitterPresent: boolean;
      jsonLdSoftwarePresent: boolean;
      jsonLdFaqPresent: boolean;
      score: number;
    };
  } | null>(null);
  const [loadingAnalytics, setLoadingAnalytics] = useState(false);
  const [downloadData, setDownloadData] = useState<{
    total: number;
    byOS: { os: string; count: number }[];
    byCountry: { country: string; count: number }[];
    recent: { id: string; ip: string; country: string | null; region: string | null; city: string | null; os: string; file: string; createdAt: string }[];
  } | null>(null);

  // License Management State
  const [licenses, setLicenses] = useState<LicenseInfo[]>([]);
  const [fleetAggregates, setFleetAggregates] = useState<TenantAggregate[]>([]);
  const [loadingLicenses, setLoadingLicenses] = useState(false);
  const [licenseOrg, setLicenseOrg] = useState('');
  const [licenseTier, setLicenseTier] = useState<'partner' | 'corporate'>('partner');
  const [licenseDays, setLicenseDays] = useState(30);
  const [licenseSeats, setLicenseSeats] = useState(50);
  const [isGeneratingLicense, setIsGeneratingLicense] = useState(false);
  const [generatedLicense, setGeneratedLicense] = useState<any | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [licenseFilter, setLicenseFilter] = useState('');
  const [revokingId, setRevokingId] = useState<string | null>(null);
  const [reactivatingId, setReactivatingId] = useState<string | null>(null);
  const [togglingAddonOrg, setTogglingAddonOrg] = useState<string | null>(null);
  const [togglingQsgOrg, setTogglingQsgOrg] = useState<string | null>(null);
  // Certificate automation (CLM) licenses, by lowercase tenant name.
  const [clmLicenses, setClmLicenses] = useState<Record<string, ClmLicenseView>>({});
  const [clmDefaults, setClmDefaults] = useState<ClmPlanDefaults | undefined>(undefined);
  // The client whose license details are open, and the button to return focus to.
  const [clmDialogTenant, setClmDialogTenant] = useState<string | null>(null);
  const clmDialogOpener = useRef<HTMLElement | null>(null);
  const openClmDialog = (tenant: string) => { clmDialogOpener.current = document.activeElement as HTMLElement | null; setClmDialogTenant(tenant); };
  const closeClmDialog = () => { setClmDialogTenant(null); clmDialogOpener.current?.focus(); };
  const fetchClmLicenses = async () => {
    try {
      const token = sessionStorage.getItem('quarkshield_token') || localStorage.getItem('quarkshield_token');
      const res = await fetch('/api/admin/clm/licenses', { headers: { 'Authorization': `Bearer ${token}` } });
      if (!res.ok) return;
      const data = await res.json();
      const map: Record<string, ClmLicenseView> = {};
      for (const l of (data.licenses || []) as ClmLicenseView[]) map[l.tenant.toLowerCase()] = l;
      setClmLicenses(map);
      if (data.defaults) setClmDefaults(data.defaults);
    } catch { /* the column then shows "Not licensed"; opening it still asks the server */ }
  };
  useEffect(() => { fetchClmLicenses(); }, []);
  const [generatingQsgOrg, setGeneratingQsgOrg] = useState<string | null>(null);
  // Shows a freshly minted QSG token ONCE (plaintext is never retrievable again).
  const [qsgTokenModal, setQsgTokenModal] = useState<{ tenant: string; name: string; token: string } | null>(null);
  const [emailingQsgToken, setEmailingQsgToken] = useState(false);
  const [qsgEmailMsg, setQsgEmailMsg] = useState<string | null>(null);
  const [emailSendingKey, setEmailSendingKey] = useState<string | null>(null);
  const [emailSuccessMsg, setEmailSuccessMsg] = useState<string | null>(null);
  const [expandedLicenseOrgs, setExpandedLicenseOrgs] = useState<Record<string, boolean>>({});
  const [collapsedWorkstations, setCollapsedWorkstations] = useState<Record<string, boolean>>({});

  // Cloud Mailer (Resend API) State
  const [mailSettings, setMailSettings] = useState<{ isConfigured: boolean; maskedKey: string; sender: string } | null>(null);
  const [resendInputKey, setResendInputKey] = useState('');
  const [resendInputSender, setResendInputSender] = useState('');
  const [showMailConfig, setShowMailConfig] = useState(false);
  const [savingMailSettings, setSavingMailSettings] = useState(false);
  const [mailSaveMsg, setMailSaveMsg] = useState<string | null>(null);

  // Copilot / AI API Key State (Gemini backend for the PQC Copilot)
  const [aiSettings, setAiSettings] = useState<{ geminiConfigured: boolean; geminiMasked: string; geminiModel: string } | null>(null);
  const [geminiInputKey, setGeminiInputKey] = useState('');
  const [showAiConfig, setShowAiConfig] = useState(false);
  const [showGeminiKey, setShowGeminiKey] = useState(false);
  const [savingAiSettings, setSavingAiSettings] = useState(false);
  const [aiSaveMsg, setAiSaveMsg] = useState<string | null>(null);

  // Stripe Custom Deals / Payment Links
  const [showStripeDealModal, setShowStripeDealModal] = useState(false);
  const [customInvites, setCustomInvites] = useState<any[]>([]);
  const [customDealForm, setCustomDealForm] = useState({
    companyName: '',
    contactName: '',
    email: '',
    amount: '4500',
    interval: 'month' as 'month' | 'year' | 'one_time',
    seats: 75,
    description: 'Bespoke Enterprise / Partner PQC Migration License'
  });
  const [dealLoading, setDealLoading] = useState(false);
  const [createdDealUrl, setCreatedDealUrl] = useState<string | null>(null);
  const [createdDealId, setCreatedDealId] = useState<string | null>(null);
  const [dealCopySuccess, setDealCopySuccess] = useState(false);
  const [sendingInviteId, setSendingInviteId] = useState<string | null>(null);
  const [inviteStatusMsg, setInviteStatusMsg] = useState<string | null>(null);

  const fetchCustomInvites = async () => {
    try {
      const token = sessionStorage.getItem('quarkshield_token') || localStorage.getItem('quarkshield_token');
      const res = await fetch('/api/billing/custom-checkout/invites', {
        headers: { 'Authorization': `Bearer ${token}` }
      });
      if (res.ok) {
        const data = await res.json();
        setCustomInvites(Array.isArray(data) ? data : []);
      }
    } catch (_) {}
  };

  const handleCreateCustomDeal = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!customDealForm.email.trim() || !customDealForm.amount) return;
    setDealLoading(true);
    setInviteStatusMsg(null);
    try {
      const token = sessionStorage.getItem('quarkshield_token') || localStorage.getItem('quarkshield_token');
      const res = await fetch('/api/billing/custom-checkout', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${token}`
        },
        body: JSON.stringify({
          companyName: customDealForm.companyName.trim(),
          contactName: customDealForm.contactName.trim(),
          email: customDealForm.email.trim(),
          amountCents: Math.round(parseFloat(customDealForm.amount) * 100),
          recurring: customDealForm.interval !== 'one_time',
          interval: customDealForm.interval === 'year' ? 'year' : 'month',
          seats: customDealForm.seats,
          description: customDealForm.description.trim()
        })
      });
      const data = await res.json();
      if (res.ok && data.checkoutUrl) {
        setCreatedDealUrl(data.checkoutUrl);
        setCreatedDealId(data.inviteId);
        fetchCustomInvites();
      } else {
        alert(data.error || 'Failed to create custom deal');
      }
    } catch (err: any) {
      alert(err.message || 'Network error');
    } finally {
      setDealLoading(false);
    }
  };

  const handleSendInviteEmail = async (inviteId: string) => {
    setSendingInviteId(inviteId);
    setInviteStatusMsg(null);
    try {
      const token = sessionStorage.getItem('quarkshield_token') || localStorage.getItem('quarkshield_token');
      const res = await fetch(`/api/billing/custom-checkout/${inviteId}/send`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${token}`
        }
      });
      const data = await res.json();
      if (res.ok) {
        setInviteStatusMsg(data.message || 'Invitation dispatched');
        fetchCustomInvites();
      } else {
        alert(data.error || 'Failed to dispatch invitation email');
      }
    } catch (err: any) {
      alert(err.message || 'Failed to send invite email');
    } finally {
      setSendingInviteId(null);
    }
  };

  const toggleWorkstationsCollapse = (orgKey: string) => {
    setCollapsedWorkstations(prev => ({
      ...prev,
      [orgKey]: !prev[orgKey]
    }));
  };

  // Group licenses hierarchically by Organization / Partner and track enrolled machines
  const groupedLicenses = useMemo(() => {
    const map = new Map<string, {
      orgKey: string;
      tenantName: string;
      customerId: string;
      tier: 'partner' | 'corporate' | 'corp';
      contactEmail: string;
      contactName: string;
      totalSeats: number;
      activeSeats: number;
      subLicenses: LicenseInfo[];
      activeCount: number;
      overallStatus: 'active' | 'expired' | 'revoked';
      nearestExpiry: string;
      machines: EnrolledMachine[];
      seatsByKey: Record<string, number>;
      usedSeats: number;
      macCount: number;
      winCount: number;
      linuxCount: number;
    }>();

    licenses.forEach(lic => {
      const orgKey = (lic.tenantName || 'UNKNOWN').trim().toUpperCase();
      const existing = map.get(orgKey);
      const isExpired = new Date(lic.expiresAt).getTime() < Date.now();
      const isRevoked = lic.status === 'revoked';
      const isActive = !isExpired && !isRevoked;

      if (!existing) {
        map.set(orgKey, {
          orgKey,
          tenantName: lic.tenantName,
          customerId: lic.customerId || '',
          tier: lic.tier,
          contactEmail: lic.contactEmail || '',
          contactName: lic.contactName || '',
          // totalSeats reflects usable capacity only — revoked/expired sub-licenses do not count.
          totalSeats: isActive ? (lic.seats || 0) : 0,
          activeSeats: isActive ? (lic.seats || 0) : 0,
          subLicenses: [lic],
          activeCount: isActive ? 1 : 0,
          overallStatus: isActive ? 'active' : isRevoked ? 'revoked' : 'expired',
          nearestExpiry: lic.expiresAt,
          machines: [],
          seatsByKey: {},
          usedSeats: 0,
          macCount: 0,
          winCount: 0,
          linuxCount: 0
        });
      } else {
        existing.subLicenses.push(lic);
        if (isActive) {
          existing.totalSeats += (lic.seats || 0);
          existing.activeSeats += (lic.seats || 0);
          existing.activeCount += 1;
        }
        if (!existing.contactEmail && lic.contactEmail) {
          existing.contactEmail = lic.contactEmail;
        }
        if (!existing.contactName && lic.contactName) {
          existing.contactName = lic.contactName;
        }
        if (isActive) {
          existing.overallStatus = 'active';
          if (!existing.nearestExpiry || new Date(lic.expiresAt).getTime() < new Date(existing.nearestExpiry).getTime()) {
            existing.nearestExpiry = lic.expiresAt;
          }
        }
      }
    });

    // Populate assigned enrolled machines for each organization
    map.forEach(group => {
      // Aggregates only: count endpoints per licence key and per tenant; no host rows.
      const keys = new Set(group.subLicenses.map(s => (s.licenseKey || '').trim().toUpperCase()).filter(Boolean));
      const osCount = (agg: TenantAggregate, test: (os: string) => boolean) =>
        Object.entries(agg.osCounts || {}).reduce((sum, [os, n]) => sum + (test(os.toLowerCase()) ? n : 0), 0);
      const isMac = (os: string) => os.includes('darwin') || os.includes('mac') || os.includes('apple');
      const isWin = (os: string) => os.includes('win') && !os.includes('darwin');
      const isLinux = (os: string) => os.includes('linux') || os.includes('ubuntu') || os.includes('debian') || os.includes('rhel');
      group.machines = [];
      group.seatsByKey = {};
      group.usedSeats = 0; group.macCount = 0; group.winCount = 0; group.linuxCount = 0;
      fleetAggregates.forEach(agg => {
        const aTenant = (agg.tenantName || '').trim().toUpperCase();
        const tenantMatch = aTenant === group.orgKey || aTenant.replace(/[\s\-_]/g, '') === group.orgKey.replace(/[\s\-_]/g, '');
        let keyed = 0;
        Object.entries(agg.seatsByLicense || {}).forEach(([k, n]) => {
          const K = k.trim().toUpperCase();
          if (keys.has(K)) { group.seatsByKey[K] = (group.seatsByKey[K] || 0) + n; keyed += n; }
        });
        if (tenantMatch) {
          group.usedSeats += agg.machineCount;
          group.macCount += osCount(agg, isMac);
          group.winCount += osCount(agg, isWin);
          group.linuxCount += osCount(agg, isLinux);
        } else {
          group.usedSeats += keyed; // another tenant name enrolled under this org's licence key
        }
      });
    });

    return Array.from(map.values());
  }, [licenses, fleetAggregates]);

  const toggleLicenseOrg = (orgKey: string) => {
    setExpandedLicenseOrgs(prev => ({
      ...prev,
      [orgKey]: !prev[orgKey]
    }));
  };

  const toggleAllLicenseOrgs = (expand: boolean) => {
    const newState: Record<string, boolean> = {};
    groupedLicenses.forEach(g => {
      newState[g.orgKey] = expand;
    });
    setExpandedLicenseOrgs(newState);
  };

  const filteredLicenseGroups = useMemo(() => {
    if (!licenseFilter) return groupedLicenses;
    const f = licenseFilter.toLowerCase().trim();
    return groupedLicenses.filter(group => {
      const matchOrg = group.tenantName.toLowerCase().includes(f) ||
                       group.orgKey.toLowerCase().includes(f) ||
                       group.customerId.toLowerCase().includes(f) ||
                       group.contactEmail.toLowerCase().includes(f) ||
                       group.contactName.toLowerCase().includes(f);
      const matchSub = group.subLicenses.some(l => 
        l.licenseKey.toLowerCase().includes(f) ||
        (l.contactEmail && l.contactEmail.toLowerCase().includes(f)) ||
        (l.contactName && l.contactName.toLowerCase().includes(f))
      );
      const matchMachine = group.machines.some(m =>
        m.hostname.toLowerCase().includes(f) ||
        m.ip.toLowerCase().includes(f) ||
        m.os.toLowerCase().includes(f) ||
        (m.agentVersion && m.agentVersion.toLowerCase().includes(f))
      );
      return matchOrg || matchSub || matchMachine;
    });
  }, [groupedLicenses, licenseFilter]);

  const filteredOperators = useMemo(() => {
    return operators.filter(op => {
      const q = operatorSearch.trim().toLowerCase();
      const matchesSearch = !q ||
        op.name.toLowerCase().includes(q) ||
        op.email.toLowerCase().includes(q) ||
        op.accessScope.toLowerCase().includes(q) ||
        op.roleDisplayName.toLowerCase().includes(q);
      const matchesRole = operatorRoleFilter === 'all' || op.role === operatorRoleFilter;
      return matchesSearch && matchesRole;
    });
  }, [operators, operatorSearch, operatorRoleFilter]);

  // User Onboarding State (Partner & Corporate)
  const [showOnboardModal, setShowOnboardModal] = useState(false);
  const [onboardOrg, setOnboardOrg] = useState('');
  const [onboardContactName, setOnboardContactName] = useState('');
  const [onboardAdminEmail, setOnboardAdminEmail] = useState('');
  const [onboardPhone, setOnboardPhone] = useState('');
  const [onboardAddress, setOnboardAddress] = useState('');
  const [onboardCity, setOnboardCity] = useState('');
  const [onboardState, setOnboardState] = useState('');
  const [onboardCountry, setOnboardCountry] = useState('United States');
  const [onboardPostalCode, setOnboardPostalCode] = useState('');
  const [onboardTier, setOnboardTier] = useState<'partner' | 'corporate'>('corporate');
  const [onboardSeats, setOnboardSeats] = useState(100);
  const [onboardSubdomain, setOnboardSubdomain] = useState('');
  const [onboard2FAPolicy, setOnboard2FAPolicy] = useState<'optional' | 'admins_only' | 'mandatory'>('admins_only');
  const [onboardStripeLink, setOnboardStripeLink] = useState('');
  const [onboardingLoading, setOnboardingLoading] = useState(false);
  const [onboardSuccessData, setOnboardSuccessData] = useState<any | null>(null);
  const [onboardError, setOnboardError] = useState<string | null>(null);
  const [copiedStripeLink, setCopiedStripeLink] = useState(false);
  const [stripeEmailSent, setStripeEmailSent] = useState(false);

  // Copy a Stripe payment link to the clipboard (with transient "copied" feedback).
  const handleCopyStripeLink = (link: string) => {
    if (!link) return;
    navigator.clipboard.writeText(link)
      .then(() => {
        setCopiedStripeLink(true);
        setTimeout(() => setCopiedStripeLink(false), 2000);
      })
      .catch(() => {});
  };

  // Send a Stripe payment link to the client. Opens the operator's mail client
  // pre-filled with the link (no unattended send from the public panel).
  const handleSendStripeLink = (recipient: string, link: string) => {
    if (!link) return;
    const to = recipient && recipient.includes('@') ? recipient : '';
    const subject = encodeURIComponent('Your QuarkShield subscription payment link');
    const body = encodeURIComponent(
      `Hello,\n\nComplete your QuarkShield subscription securely via Stripe:\n${link}\n\nQuarkShield Commercial Operations`
    );
    setStripeEmailSent(true);
    setTimeout(() => setStripeEmailSent(false), 2500);
    window.location.href = `mailto:${to}?subject=${subject}&body=${body}`;
  };

  // License Generator Selection
  const [selectedOnboardedSlug, setSelectedOnboardedSlug] = useState('');

  const handleOnboardSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!onboardOrg.trim() || !onboardAdminEmail.trim()) {
      setOnboardError('Organization name and administrator email are required.');
      return;
    }

    setOnboardingLoading(true);
    setOnboardError(null);
    setOnboardSuccessData(null);

    // Stripe credit card link is strictly OPTIONAL (corporate & enterprise clients pay via Check or ACH)
    const cleanStripeLink = onboardStripeLink.trim();

    try {
      const token = sessionStorage.getItem('quarkshield_token') || localStorage.getItem('quarkshield_token');
      const res = await fetch('/api/admin/onboard-user', {
        method: 'POST',
        headers: { 
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${token}`
        },
        body: JSON.stringify({
          orgName: onboardOrg.trim(),
          accountType: onboardTier,
          contactName: onboardContactName.trim() || 'Primary Contact',
          adminEmail: onboardAdminEmail.trim(),
          phone: onboardPhone.trim(),
          address: onboardAddress.trim(),
          city: onboardCity.trim(),
          state: onboardState.trim(),
          country: onboardCountry.trim(),
          postalCode: onboardPostalCode.trim(),
          seats: onboardSeats,
          tier: onboardTier === 'partner' ? 'partner' : 'growth',
          twoFactorPolicy: onboard2FAPolicy,
          stripePaymentLink: cleanStripeLink
        })
      });

      if (!res.ok) {
        const errData = await res.json();
        throw new Error(errData.error || `HTTP ${res.status}`);
      }

      const data = await res.json();
      setOnboardSuccessData(data.client || data.tenant || data);
      fetchClients();
    } catch (err: any) {
      // Never pretend a tenant was provisioned when the API call failed.
      console.warn('API onboard-user error:', err);
      setOnboardError(`Onboarding failed: ${err.message || 'server unavailable'}. Nothing was created.`);
    } finally {
      setOnboardingLoading(false);
    }
  };

  const handleProceedToIssueLicense = (client: ClientInfo) => {
    setSelectedOnboardedSlug(client.name);
    setLicenseOrg(client.displayName || client.name);
    setLicenseTier(client.accountType === 'partner' ? 'partner' : 'corporate');
    setLicenseSeats(client.mcaLimit || (client.accountType === 'partner' ? 50 : 500));
    setLicenseDays(client.accountType === 'partner' ? 30 : 365);
    setActiveSubTab('licenses');
  };

  const fetchLicenses = async () => {
    setLoadingLicenses(true);
    try {
      const token = sessionStorage.getItem('quarkshield_token') || localStorage.getItem('quarkshield_token');
      const [licRes, machRes] = await Promise.allSettled([
        fetch('/api/admin/licenses', {
          headers: { 'Authorization': `Bearer ${token}` }
        }),
        // Seat usage comes from per-tenant AGGREGATES. Host rows (hostname / IP) are tenant
        // data and are not available to the platform console without a support grant.
        fetch('/api/admin/fleet/summary', {
          headers: { 'Authorization': `Bearer ${token}` }
        })
      ]);

      if (licRes.status === 'fulfilled' && licRes.value.ok) {
        const data = await licRes.value.json();
        setLicenses(data);
      } else {
        throw new Error('Server returned non-200 response for licenses');
      }

      if (machRes.status === 'fulfilled' && machRes.value.ok) {
        const mData = await machRes.value.json();
        setFleetAggregates(Array.isArray(mData?.tenants) ? mData.tenants : []);
      }
    } catch (err: any) {
      // Never show simulated licenses/machines: an operator would act on fake data.
      console.warn('Backend licenses endpoint failed:', err);
      setLicenses([]);
      setFleetAggregates([]);
      setErrorMessage(`Could not load licenses: ${err?.message || 'server unavailable'}`);
    }
  };

  const handleGenerateLicense = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!licenseOrg.trim()) return;
    setIsGeneratingLicense(true);
    try {
      const token = sessionStorage.getItem('quarkshield_token') || localStorage.getItem('quarkshield_token');
      const res = await fetch('/api/admin/licenses/generate', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${token}`
        },
        body: JSON.stringify({
          tenantName: licenseOrg.trim(),
          clientSlug: selectedOnboardedSlug || undefined,
          tier: licenseTier,
          durationDays: licenseDays,
          seats: licenseSeats
        })
      });

      if (res.ok) {
        const data = await res.json();
        const selClient = clients.find(c => 
          c.name === selectedOnboardedSlug || 
          c.name.toLowerCase() === licenseOrg.toLowerCase() || 
          c.displayName?.toLowerCase() === licenseOrg.toLowerCase() ||
          c.name.toLowerCase().replace(/[^a-z0-9]/g, '') === licenseOrg.toLowerCase().replace(/[^a-z0-9]/g, '')
        );
        const finalData = {
          ...data,
          contactEmail: data.contactEmail || selClient?.adminEmail || '',
          contactName: data.contactName || selClient?.contactName || selClient?.displayName || data.tenantName
        };
        setGeneratedLicense(finalData);
        setLicenseOrg('');
        setSelectedOnboardedSlug('');
        fetchLicenses();
        fetchClients();
      } else {
        const errData = await res.json();
        alert(errData.error || 'Failed to generate license key.');
      }
    } catch (err: any) {
      // Never mint a license client-side: a locally "simulated" key is unsigned and
      // would be rejected by every agent that tries to enroll with it.
      alert(`License generation failed: ${err.message || 'server unavailable'}. No key was issued.`);
    }
  };

  const handleRevokeLicense = async (id: string, key: string) => {
    // Build a confirmation that warns loudly when the key is still inside its paid term —
    // revoking early is the "did I make a mistake?" case the operator asked us to guard.
    const lic = licenses.find(l => l.id === id || l.licenseKey === key);
    const exp = lic?.expiresAt ? new Date(lic.expiresAt) : null;
    const stillValid = !!(exp && exp.getTime() > Date.now());
    const org = lic?.tenantName ? ` for ${lic.tenantName}` : '';
    const warn = stillValid
      ? `⚠️ This license${org} is still VALID until ${exp!.toLocaleDateString()}.\n\n`
      : '';
    const msg =
      `${warn}Revoke license key ${key}?\n\n` +
      `• Endpoints using this key immediately lose central fleet authorization.\n` +
      `• The tenant admin will be emailed about the revocation.\n` +
      `• This can be undone later with Reactivate.`;
    if (!window.confirm(msg)) return;
    setRevokingId(id);
    try {
      const token = sessionStorage.getItem('quarkshield_token') || localStorage.getItem('quarkshield_token');
      const res = await fetch(`/api/admin/licenses/${id}`, {
        method: 'DELETE',
        headers: { 'Authorization': `Bearer ${token}` }
      });
      setLicenses(prev => prev.map(l => (l.id === id || l.licenseKey === key) ? { ...l, status: 'revoked' } : l));
      try {
        const data = await res.json();
        if (data?.success && data.emailed === false && data.tenant) {
          console.warn(`License revoked but tenant notification not sent: ${data.emailError || 'no contact email'}`);
        }
      } catch { /* ignore body parse */ }
    } catch (err) {
      setLicenses(prev => prev.map(l => (l.id === id || l.licenseKey === key) ? { ...l, status: 'revoked' } : l));
    } finally {
      setRevokingId(null);
    }
  };

  const handleReactivateLicense = async (id: string, key: string) => {
    const lic = licenses.find(l => l.id === id || l.licenseKey === key);
    const org = lic?.tenantName ? ` for ${lic.tenantName}` : '';
    if (!window.confirm(
      `Reactivate license key ${key}${org}?\n\n` +
      `• Enrolled endpoints regain central fleet authorization.\n` +
      `• If the key is past its expiry, it is extended by its original term from today.\n` +
      `• The tenant admin will be emailed.`
    )) return;
    setReactivatingId(id);
    try {
      const token = sessionStorage.getItem('quarkshield_token') || localStorage.getItem('quarkshield_token');
      const res = await fetch(`/api/admin/licenses/${id}/reactivate`, {
        method: 'POST',
        headers: { 'Authorization': `Bearer ${token}` }
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok && data?.success) {
        setLicenses(prev => prev.map(l => (l.id === id || l.licenseKey === key)
          ? { ...l, status: 'active', ...(data.expiresAt ? { expiresAt: data.expiresAt } : {}) }
          : l));
      } else {
        alert(data?.error || 'Failed to reactivate license.');
      }
    } catch (err: any) {
      alert(`Reactivate failed: ${err?.message || 'server unavailable'}`);
    } finally {
      setReactivatingId(null);
    }
  };

  // Enable/disable the Risk Assurance add-on (Threat & Risk Graph) for a tenant.
  const handleToggleThreatModel = async (orgName: string, enable: boolean) => {
    setTogglingAddonOrg(orgName.toUpperCase());
    try {
      const token = sessionStorage.getItem('quarkshield_token') || localStorage.getItem('quarkshield_token');
      const res = await fetch(`/api/admin/clients/${encodeURIComponent(orgName)}/addons`, {
        method: 'POST',
        headers: { 'Authorization': `Bearer ${token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ addon: 'risk_assurance', enabled: enable })
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok && data?.success) {
        const addons: string[] = (data.addons || []).map((a: string) => String(a).toLowerCase());
        setClients(prev => prev.map(c =>
          (c.name.toLowerCase() === orgName.toLowerCase()
            || c.name.replace(/-/g, '').toLowerCase() === orgName.replace(/-/g, '').toLowerCase())
            ? { ...c, planAddons: addons }
            : c));
      } else if (res.status === 409) {
        alert(data?.error || 'Risk Assurance can only be enabled for Enterprise-class tenants. Activate an Enterprise/Corporate license for this tenant first.');
      } else {
        alert(data?.error || 'Failed to update Threat Model add-on.');
      }
    } catch (err: any) {
      alert(`Could not update add-on: ${err?.message || 'server unavailable'}`);
    } finally {
      setTogglingAddonOrg(null);
    }
  };

  // Enable/disable the QSG posture add-on (external control-plane read access) for a tenant.
  const handleToggleQsg = async (orgName: string, enable: boolean) => {
    setTogglingQsgOrg(orgName.toUpperCase());
    try {
      const token = sessionStorage.getItem('quarkshield_token') || localStorage.getItem('quarkshield_token');
      const res = await fetch(`/api/admin/clients/${encodeURIComponent(orgName)}/addons`, {
        method: 'POST',
        headers: { 'Authorization': `Bearer ${token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ addon: 'qsg_posture', enabled: enable })
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok && data?.success) {
        const addons: string[] = (data.addons || []).map((a: string) => String(a).toLowerCase());
        setClients(prev => prev.map(c =>
          (c.name.toLowerCase() === orgName.toLowerCase()
            || c.name.replace(/-/g, '').toLowerCase() === orgName.replace(/-/g, '').toLowerCase())
            ? { ...c, planAddons: addons }
            : c));
      } else {
        alert(data?.error || 'Failed to update QSG add-on.');
      }
    } catch (err: any) {
      alert(`Could not update add-on: ${err?.message || 'server unavailable'}`);
    } finally {
      setTogglingQsgOrg(null);
    }
  };

  // Mint a read-only posture service token for QSG (shown once). License-gated server-side.
  const handleGenerateQsgToken = async (orgName: string) => {
    setGeneratingQsgOrg(orgName.toUpperCase());
    try {
      const token = sessionStorage.getItem('quarkshield_token') || localStorage.getItem('quarkshield_token');
      const res = await fetch(`/api/admin/clients/${encodeURIComponent(orgName)}/service-tokens`, {
        method: 'POST',
        headers: { 'Authorization': `Bearer ${token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: 'qsg-control', scopes: ['posture:read'], expiresInDays: 365 })
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok && data?.token) {
        setQsgTokenModal({ tenant: orgName, name: data.name || 'qsg-control', token: data.token });
      } else {
        alert(data?.error || `Failed to generate QSG token (server returned ${res.status}).`);
      }
    } catch (err: any) {
      alert(`Could not generate QSG token: ${err?.message || 'server unavailable'}`);
    } finally {
      setGeneratingQsgOrg(null);
    }
  };

  // Email the just-minted QSG token to the customer (only possible now — it is hash-only
  // at rest and cannot be re-sent later). The server falls back to the tenant's admin_email.
  const handleEmailQsgToken = async (tenant: string, tokenValue: string, contactEmail?: string) => {
    setEmailingQsgToken(true);
    setQsgEmailMsg(null);
    try {
      const token = sessionStorage.getItem('quarkshield_token') || localStorage.getItem('quarkshield_token');
      const res = await fetch(`/api/admin/clients/${encodeURIComponent(tenant)}/service-tokens/email`, {
        method: 'POST',
        headers: { 'Authorization': `Bearer ${token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify(contactEmail ? { token: tokenValue, contactEmail } : { token: tokenValue })
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok && data?.ok) {
        setQsgEmailMsg(`Sent to ${data.recipient}`);
      } else if (res.status === 400 && /recipient email/i.test(data?.error || '')) {
        // No email on record — ask the admin, then retry once.
        const input = window.prompt(`Enter recipient email for the ${tenant} QSG token (from Support@quarkshield.ai):`, '');
        if (input && input.trim()) {
          await handleEmailQsgToken(tenant, tokenValue, input.trim());
          return;
        }
      } else {
        setQsgEmailMsg(data?.error || `Failed to send (server returned ${res.status}).`);
      }
    } catch (err: any) {
      setQsgEmailMsg(`Could not send: ${err?.message || 'server unavailable'}`);
    } finally {
      setEmailingQsgToken(false);
    }
  };

  const fetchMailSettings = async () => {
    try {
      const token = sessionStorage.getItem('quarkshield_token') || localStorage.getItem('quarkshield_token');
      const res = await fetch('/api/admin/settings/mail', {
        headers: { 'Authorization': `Bearer ${token}` }
      });
      if (res.ok) {
        const data = await res.json();
        setMailSettings(data);
      }
    } catch (e) {
      console.warn('Could not fetch mail settings:', e);
    }
  };

  const handleSaveMailSettings = async () => {
    if (!resendInputKey.trim()) {
      alert('Please enter a valid Resend API key (starts with re_...).');
      return;
    }
    setSavingMailSettings(true);
    try {
      const token = sessionStorage.getItem('quarkshield_token') || localStorage.getItem('quarkshield_token');
      const res = await fetch('/api/admin/settings/mail', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${token}`
        },
        body: JSON.stringify({
          apiKey: resendInputKey.trim(),
          sender: resendInputSender.trim() || 'License@quarkshield.ai'
        })
      });
      const data = await res.json();
      if (res.ok && data.success) {
        setMailSaveMsg(data.message || 'Resend API key updated successfully!');
        setResendInputKey('');
        fetchMailSettings();
        setTimeout(() => setMailSaveMsg(null), 6000);
      } else {
        alert(data.error || 'Failed to save mail settings');
      }
    } catch (err: any) {
      alert('Error updating mail settings: ' + err.message);
    } finally {
      setSavingMailSettings(false);
    }
  };

  const fetchAiSettings = async () => {
    try {
      const token = sessionStorage.getItem('quarkshield_token') || localStorage.getItem('quarkshield_token');
      const res = await fetch('/api/admin/settings/ai', { headers: { 'Authorization': `Bearer ${token}` } });
      if (res.ok) setAiSettings(await res.json());
    } catch (e) {
      console.warn('Could not fetch AI settings:', e);
    }
  };

  const handleSaveAiSettings = async () => {
    if (!geminiInputKey.trim()) {
      alert('Please enter a Gemini API key (starts with AIza...).');
      return;
    }
    setSavingAiSettings(true);
    setAiSaveMsg(null);
    try {
      const token = sessionStorage.getItem('quarkshield_token') || localStorage.getItem('quarkshield_token');
      const res = await fetch('/api/admin/settings/ai', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${token}` },
        body: JSON.stringify({ provider: 'gemini', apiKey: geminiInputKey.trim() })
      });
      const data = await res.json();
      if (res.ok && data.success) {
        setAiSaveMsg(data.message || 'Gemini API key saved.');
        setGeminiInputKey('');
        fetchAiSettings();
        setTimeout(() => setAiSaveMsg(null), 8000);
      } else {
        alert(data.error || 'Failed to save AI settings');
      }
    } catch (err: any) {
      alert('Error updating AI settings: ' + err.message);
    } finally {
      setSavingAiSettings(false);
    }
  };

  const handleSendLicenseEmail = async (license: any) => {
    if (!license || !license.licenseKey) return;

    let recipientEmail = license.contactEmail || '';
    let recipientName = license.contactName || license.tenantName || '';

    // If no email on license object, check the onboarded clients list automatically
    if (!recipientEmail) {
      const matchingClient = clients.find(c => 
        c.name.toLowerCase() === (license.tenantName || '').toLowerCase() ||
        (c.displayName && c.displayName.toLowerCase() === (license.tenantName || '').toLowerCase()) ||
        c.name.toLowerCase().replace(/[^a-z0-9]/g, '') === (license.tenantName || '').toLowerCase().replace(/[^a-z0-9]/g, '') ||
        (license.customerId && c.customerId === license.customerId)
      );
      if (matchingClient?.adminEmail) {
        recipientEmail = matchingClient.adminEmail;
        if (!recipientName) recipientName = matchingClient.contactName || matchingClient.displayName || license.tenantName;
      }
    }

    // Only if ABSOLUTELY no email is on record, ask the Super Admin
    if (!recipientEmail) {
      const input = window.prompt(
        `Enter recipient email address for ${license.tenantName} license dispatch (from License@Quarkshield.ai):`,
        ''
      );
      if (!input || !input.trim()) return;
      recipientEmail = input.trim();
    }

    setEmailSendingKey(license.licenseKey);
    setEmailSuccessMsg(null);

    try {
      const token = sessionStorage.getItem('quarkshield_token') || localStorage.getItem('quarkshield_token');
      const res = await fetch('/api/admin/licenses/send-email', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${token}`
        },
        body: JSON.stringify({
          licenseKey: license.licenseKey,
          tenantName: license.tenantName,
          contactEmail: recipientEmail,
          contactName: recipientName,
          customerId: license.customerId,
          tier: license.tier,
          seats: license.seats,
          durationDays: license.durationDays,
          expiresAt: license.expiresAt
        })
      });

      const data = await res.json();
      if (res.ok && data.success) {
        setEmailSuccessMsg(`✓ License key automatically dispatched via Resend API to ${recipientEmail} (Sender: License@Quarkshield.ai).`);
        setTimeout(() => setEmailSuccessMsg(null), 8000);
      } else {
        alert(data.error || 'Failed to dispatch license email via Resend API.');
      }
    } catch (err: any) {
      alert('Error dispatching license email: ' + (err.message || 'Network error'));
    } finally {
      setEmailSendingKey(null);
    }
  };

  const handleCopyKey = (key: string) => {
    navigator.clipboard.writeText(key);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 2500);
  };

  const fetchAnalytics = async () => {
    setLoadingAnalytics(true);
    try {
      const token = sessionStorage.getItem('quarkshield_token') || localStorage.getItem('quarkshield_token');
      const res = await fetch('/api/admin/seo-geo-analytics', {
        headers: { 'Authorization': `Bearer ${token}` }
      });
      if (res.ok) {
        const data = await res.json();
        setAnalyticsData(data);
      } else {
        throw new Error('Server returned non-200 response');
      }
      // Real agent-download analytics (OS + geo)
      try {
        const dlRes = await fetch('/api/admin/download-analytics', { headers: { 'Authorization': `Bearer ${token}` } });
        if (dlRes.ok) setDownloadData(await dlRes.json());
      } catch { /* non-fatal */ }
    } catch (err) {
      // No invented crawler/referrer numbers: leave analytics empty on failure.
      console.warn('Backend analytics endpoint failed:', err);
      setAnalyticsData(null);
    } finally {
      setLoadingAnalytics(false);
    }
  };

  useEffect(() => {
    if (activeSubTab === 'analytics') {
      fetchAnalytics();
    } else if (activeSubTab === 'licenses' || activeSubTab === 'registry') {
      fetchLicenses();
      fetchCustomInvites();
    }
  }, [activeSubTab]);



  // Fetch client list and users from Express API
  // Superadmin plan change (BILL-2b): sets tier + seats on BOTH the client record and the
  // tenant's ACTIVE license in one call, so entitlement and the displayed scale stay in
  // sync. Optimistic; reverts on error.
  const PLAN_SEAT_OPTIONS = [25, 50, 100, 250, 500, 1000, 5000];
  const updatePlan = async (clientName: string, tier: string, seats: number) => {
    const norm = (s: string) => (s || '').trim().toLowerCase().replace(/[\s\-_]/g, '');
    const target = norm(clientName);
    const licSnap = licenses;
    const cliSnap = clients;
    setLicenses(ls => ls.map(l =>
      (l.status === 'active' && norm(l.tenantName) === target) ? { ...l, tier: tier as any, seats } : l
    ));
    setClients(cs => cs.map(c => (c.name === clientName ? { ...c, subscriptionTier: tier, mcaLimit: seats } : c)));
    try {
      const token = sessionStorage.getItem('quarkshield_token') || localStorage.getItem('quarkshield_token');
      const res = await fetch(`/api/admin/clients/${encodeURIComponent(clientName)}/plan`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${token}` },
        body: JSON.stringify({ tier, seats })
      });
      if (!res.ok) throw new Error(res.status === 403 ? 'Access Denied: Admin privileges required.' : `Plan update failed (${res.status})`);
    } catch (e: any) {
      setLicenses(licSnap); setClients(cliSnap); // revert
      setErrorMessage(e.message || 'Failed to update plan');
    }
  };
  const selStyle: React.CSSProperties = {
    fontWeight: 600, fontSize: '0.72rem', color: '#0f172a',
    background: '#ffffff', border: '1px solid #e2e8f0',
    borderRadius: '4px', padding: '0.1rem 0.25rem', cursor: 'pointer',
  };

  const fetchClients = async () => {
    setIsRefreshing(true);
    setErrorMessage(null);
    try {
      const token = sessionStorage.getItem('quarkshield_token') || localStorage.getItem('quarkshield_token');
      const res = await fetch('/api/admin/clients', {
        headers: { 'Authorization': `Bearer ${token}` }
      });
      if (!res.ok) {
        throw new Error(res.status === 403 ? 'Access Denied: Admin privileges required.' : 'Failed to fetch client list.');
      }
      const data = await res.json();
      setClients(data);
      
      // Fetch stats for each client
      data.forEach((c: ClientInfo) => {
        fetchStatsForClient(c.name);
      });

      // Fetch users
      const usersRes = await fetch('/api/admin/users', {
        headers: { 'Authorization': `Bearer ${token}` }
      });
      let loadedUsers: UserInfo[] = [];
      if (usersRes.ok) {
        loadedUsers = await usersRes.json();
      }

      // Ensure every registered client has a corresponding user record so the Tenant Registry displays all tenants
      const existingUserEmails = new Set(loadedUsers.map(u => u.email.toLowerCase().trim()));
      data.forEach((c: ClientInfo) => {
        const adminEmail = c.adminEmail || `${c.name}@quarkshield.ai`;
        if (!existingUserEmails.has(adminEmail.toLowerCase().trim())) {
          loadedUsers.push({
            id: `client-usr-${c.name}`,
            email: adminEmail,
            role: 'admin',
            email_verified: true,
            cmdb_enabled: true,
            playbook_enabled: true,
            web3_enabled: false,
            row_locked: false,
            company: c.displayName || c.name,
            last_login: new Date().toISOString(),
            created_at: c.createdAt || new Date().toISOString()
          });
          existingUserEmails.add(adminEmail.toLowerCase().trim());
        }
      });
      setUsers(loadedUsers);
    } catch (err: any) {
      // Never render fabricated tenants/users when the API fails: an operator would
      // act on fake data. Show the real error and empty tables instead.
      console.warn('Backend admin endpoints unavailable:', err);
      setClients([]);
      setClientStats({});
      setUsers([]);
      setErrorMessage(err?.message ? `Could not load platform data: ${err.message}` : 'Could not load platform data from the server.');
      if (err.message && err.message.includes('Access Denied')) {
        setErrorMessage(err.message);
      }
    } finally {
      setIsRefreshing(false);
    }
  };

  const fetchStatsForClient = async (name: string) => {
    try {
      const token = sessionStorage.getItem('quarkshield_token');
      const res = await fetch(`/api/admin/clients/${name}/stats`, {
        headers: { 'Authorization': `Bearer ${token}` }
      });
      if (res.ok) {
        const statsData = await res.json();
        setClientStats(prev => ({ ...prev, [name]: statsData }));
      }
    } catch (err) {
      console.error(`Error loading stats for ${name}:`, err);
    }
  };

  const handleUpdateSubscription = async (name: string, tier: string, limit: number, anthropicKey?: string) => {
    try {
      const token = sessionStorage.getItem('quarkshield_token');
      const res = await fetch(`/api/admin/clients/${name}/settings`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${token}`
        },
        body: JSON.stringify({ tier, limit, anthropicKey })
      });
      
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Failed to update subscription settings.');
      }
      
      // Re-fetch stats to update UI
      fetchStatsForClient(name);
    } catch (err: any) {
      console.error('Failed to update subscription:', err);
      alert(`Error updating subscription: ${err.message}`);
    }
  };

  useEffect(() => {
    fetchClients();
    fetchLicenses();
  }, []);

  // Handle Inline Client Provisioning (Deploy Tenant)
  const handleDeployInline = async (email: string, namePrefix: string) => {
    setIsRefreshing(true);
    setErrorMessage(null);

    // Calculate ports dynamically
    const appPorts = clients.map((c: ClientInfo) => c.appPort).filter((p: number) => p > 0);
    const dbPorts = clients.map((c: ClientInfo) => c.dbPort).filter((p: number) => p > 0);
    const maxAppPort = appPorts.length > 0 ? Math.max(...appPorts) : 5000;
    const maxDbPort = dbPorts.length > 0 ? Math.max(...dbPorts) : 5432;
    const nextAppPort = maxAppPort + 1;
    const nextDbPort = maxDbPort + 1;

    try {
      const token = sessionStorage.getItem('quarkshield_token');
      const res = await fetch('/api/admin/clients', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${token}`
        },
        body: JSON.stringify({
          name: namePrefix,
          appPort: nextAppPort,
          dbPort: nextDbPort,
          geminiApiKey: '',
          email
        })
      });

      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Failed to provision client stack.');
      }

      alert(`Success: ${data.message}`);
      fetchClients();
    } catch (err: any) {
      console.error('Provisioning failed:', err);
      setErrorMessage(err.message);
      alert(`Provisioning Error: ${err.message}`);
    } finally {
      setIsRefreshing(false);
    }
  };

  // Handle Client Decommissioning
  const handleDecommission = async (name: string) => {
    const confirm = window.confirm(`WARNING: Are you sure you want to decommission client '${name}'? This will completely terminate all their containers and PERMANENTLY delete their entire database volume.`);
    if (!confirm) return;

    setIsRefreshing(true);
    try {
      const token = sessionStorage.getItem('quarkshield_token');
      const res = await fetch(`/api/admin/clients/${name}`, {
        method: 'DELETE',
        headers: { 'Authorization': `Bearer ${token}` }
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Failed to decommission client.');
      }
      alert(data.message);
      fetchClients();
    } catch (err: any) {
      console.error('Decommission failed:', err);
      alert(`Error: ${err.message}`);
    } finally {
      setIsRefreshing(false);
    }
  };

  // Download Executive Audit Report for any tenant (Super Admin)
  const downloadExecutiveReport = async (tenant: string, format: 'pdf' | 'docx') => {
    try {
      const token = sessionStorage.getItem('quarkshield_token') || localStorage.getItem('quarkshield_token');
      const headers: Record<string, string> = {};
      if (token) headers['Authorization'] = `Bearer ${token}`;
      const res = await fetch(`/api/reports/executive?tenant=${encodeURIComponent(tenant)}&format=${format}`, {
        headers,
        credentials: 'include'
      });
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        throw new Error(err.error || `Server returned HTTP ${res.status}`);
      }
      const blob = await res.blob();
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `QuarkShield-Executive-Report-${tenant.toUpperCase()}-${new Date().toISOString().split('T')[0]}.${format}`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      window.URL.revokeObjectURL(url);
    } catch (err: any) {
      console.error('Failed to download executive report:', err);
      alert(`Executive report export error: ${err.message}`);
    }
  };

  // Toggle user row lock state
  const handleToggleLock = async (userId: string, currentLocked: boolean) => {
    try {
      const token = sessionStorage.getItem('quarkshield_token');
      const res = await fetch(`/api/admin/users/${userId}/lock`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${token}`
        },
        body: JSON.stringify({ locked: !currentLocked })
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Failed to toggle lock.');
      }
      
      // Update local state directly for responsive feedback
      setUsers(prev => prev.map(u => u.id === userId ? { ...u, row_locked: !currentLocked } : u));
    } catch (err: any) {
      console.error('Toggle lock failed:', err);
      alert(`Lock Toggle Error: ${err.message}`);
    }
  };

  // Toggle user CMDB premium feature
  const handleToggleCMDB = async (userId: string, targetEnabled: boolean) => {
    try {
      const token = sessionStorage.getItem('quarkshield_token');
      const res = await fetch(`/api/admin/users/${userId}/cmdb`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${token}`
        },
        body: JSON.stringify({ enabled: targetEnabled })
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Failed to toggle Crypto CMDB status.');
      }
      alert(data.message);
      
      // Update local state directly for responsive feedback
      setUsers(prev => prev.map(u => u.id === userId ? { ...u, cmdb_enabled: targetEnabled } : u));
    } catch (err: any) {
      console.error('CMDB toggle failed:', err);
      alert(`CMDB Config Error: ${err.message}`);
    }
  };

  // Toggle user Quark Migrate playbook feature
  const handleTogglePlaybook = async (userId: string, targetEnabled: boolean) => {
    try {
      const token = sessionStorage.getItem('quarkshield_token');
      const res = await fetch(`/api/admin/users/${userId}/playbook`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${token}`
        },
        body: JSON.stringify({ enabled: targetEnabled })
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Failed to toggle Quark Migrate status.');
      }
      alert(data.message);
      
      // Update local state directly for responsive feedback
      setUsers(prev => prev.map(u => u.id === userId ? { ...u, playbook_enabled: targetEnabled } : u));
    } catch (err: any) {
      console.error('Playbook toggle failed:', err);
      alert(`Playbook Config Error: ${err.message}`);
    }
  };

  // Toggle user Web3 & Blockchain feature
  const handleToggleWeb3 = async (userId: string, targetEnabled: boolean) => {
    try {
      const token = sessionStorage.getItem('quarkshield_token');
      const res = await fetch(`/api/admin/users/${userId}/web3`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${token}`
        },
        body: JSON.stringify({ enabled: targetEnabled })
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Failed to toggle Web3 & Blockchain PQC status.');
      }
      alert(data.message);
      
      // Update local state directly for responsive feedback
      setUsers(prev => prev.map(u => u.id === userId ? { ...u, web3_enabled: targetEnabled } : u));
    } catch (err: any) {
      console.error('Web3 toggle failed:', err);
      alert(`Web3 Config Error: ${err.message}`);
    }
  };

  // Reset user password
  const handleResetPassword = async (userId: string, email: string) => {
    const newPassword = prompt(`Enter new password for ${email} (minimum 6 characters, or leave blank to auto-generate a secure temporary password):`);
    if (newPassword === null) return; // User cancelled
    if (newPassword.trim().length > 0 && newPassword.trim().length < 6) {
      alert("Custom password must be at least 6 characters long.");
      return;
    }
    
    try {
      const token = sessionStorage.getItem('quarkshield_token') || localStorage.getItem('quarkshield_token');
      const res = await fetch(`/api/admin/users/${userId}/reset-password`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${token}`
        },
        body: JSON.stringify({ password: newPassword.trim() })
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Failed to reset user password.');
      }
      alert(`Password Reset Successful!\n\nUser: ${email}\nNew Password: ${data.password || newPassword.trim()}\n\n${data.message}`);
    } catch (err: any) {
      console.error('Password reset failed:', err);
      alert(`Reset Error: ${err.message}`);
    }
  };

  // Toggle user role (promote/demote)
  const handleToggleRole = async (userId: string, targetRole: 'admin' | 'user') => {
    try {
      const token = sessionStorage.getItem('quarkshield_token');
      const res = await fetch(`/api/admin/users/${userId}/role`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${token}`
        },
        body: JSON.stringify({ role: targetRole })
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Failed to toggle user role.');
      }
      alert(data.message);
      
      // Update local state directly for responsive feedback
      setUsers(prev => prev.map(u => u.id === userId ? { ...u, role: targetRole } : u));
    } catch (err: any) {
      console.error('Role toggle failed:', err);
      alert(`Role Config Error: ${err.message}`);
    }
  };

  // User Deletion Modal & Confirmation State
  const [userToDelete, setUserToDelete] = useState<UserInfo | null>(null);
  const [isDeletingUser, setIsDeletingUser] = useState(false);

  const handleConfirmDeleteUser = async () => {
    if (!userToDelete) return;
    setIsDeletingUser(true);
    try {
      const token = sessionStorage.getItem('quarkshield_token');
      const res = await fetch(`/api/admin/users/${userToDelete.id}`, {
        method: 'DELETE',
        headers: { 'Authorization': `Bearer ${token}` }
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Failed to delete user account.');
      }
      alert(data.message);
      setUsers(prev => prev.filter(u => u.id !== userToDelete.id));
      setUserToDelete(null);
      fetchClients();
    } catch (err: any) {
      console.error('User deletion failed:', err);
      alert(`Deletion Error: ${err.message}`);
    } finally {
      setIsDeletingUser(false);
    }
  };

  // Search and Sort State
  const [searchQuery, setSearchQuery] = useState('');
  const [sortField, setSortField] = useState<'email' | 'row_locked' | 'last_login' | 'status' | 'appPort' | 'userCount'>('email');
  const [sortDirection, setSortDirection] = useState<'asc' | 'desc'>('asc');

  const requestSort = (field: typeof sortField) => {
    if (sortField === field) {
      setSortDirection(prev => prev === 'asc' ? 'desc' : 'asc');
    } else {
      setSortField(field);
      setSortDirection('asc');
    }
  };

  // Filter users based on search query (email or workspace prefix)
  // Display tenant client accounts (superadmin accounts are kept separate unless explicitly queried)
  const isExplicitSuperSearch = searchQuery.toLowerCase().includes('super');
  const filteredUsers = users.filter(u => {
    // Only exclude pure platform system superadmins if not querying explicitly
    if (!isExplicitSuperSearch && u.email.toLowerCase() === 'admin@quarkshield.ai') {
      return false;
    }
    const sanitizedPrefix = getSanitizedPrefix(u.email);
    const client = clients.find(c => 
      (c.adminEmail && c.adminEmail.toLowerCase().trim() === u.email.toLowerCase().trim()) ||
      c.name === sanitizedPrefix ||
      (u.company && (c.displayName?.toLowerCase().includes(u.company.toLowerCase()) || c.name.toLowerCase().includes(u.company.toLowerCase())))
    );
    const q = searchQuery.toLowerCase();
    return u.email.toLowerCase().includes(q) || 
           sanitizedPrefix.includes(q) ||
           (client && (client.name.toLowerCase().includes(q) || (client.displayName && client.displayName.toLowerCase().includes(q)))) ||
           (u.company && u.company.toLowerCase().includes(q));
  });

  // Helper to extract sorting values
  const getSortValue = (u: UserInfo, field: typeof sortField) => {
    const sanitizedPrefix = getSanitizedPrefix(u.email);
    const client = clients.find(c => 
      (c.adminEmail && c.adminEmail.toLowerCase().trim() === u.email.toLowerCase().trim()) ||
      c.name === sanitizedPrefix ||
      (u.company && (c.displayName?.toLowerCase().includes(u.company.toLowerCase()) || c.name.toLowerCase().includes(u.company.toLowerCase())))
    );
    const stats = client ? clientStats[client.name] : null;

    switch (field) {
      case 'email':
        return (client?.displayName || u.company || u.email).toLowerCase();
      case 'row_locked':
        return u.row_locked ? 1 : 0;
      case 'last_login':
        return u.last_login ? new Date(u.last_login).getTime() : 0;
      case 'status':
        if (!client) return 0;
        const isOnline = stats ? stats.status === 'active' : client.status === 'active';
        return isOnline ? 2 : 1;
      case 'appPort':
        return client ? client.appPort : 0;
      case 'userCount':
        return stats ? stats.userCount : 0;
      default:
        return '';
    }
  };

  // Sort filtered users
  const sortedUsers = [...filteredUsers].sort((a, b) => {
    const valA = getSortValue(a, sortField);
    const valB = getSortValue(b, sortField);

    if (valA < valB) return sortDirection === 'asc' ? -1 : 1;
    if (valA > valB) return sortDirection === 'asc' ? 1 : -1;
    return 0;
  });

  const renderSortableHeader = (label: string, field: typeof sortField, style?: React.CSSProperties) => {
    const isActive = sortField === field;
    return (
      <th 
        onClick={() => requestSort(field)} 
        onMouseEnter={(e) => e.currentTarget.style.color = 'var(--accent-cyan)'}
        onMouseLeave={(e) => e.currentTarget.style.color = isActive ? 'var(--accent-cyan)' : 'var(--text-secondary)'}
        style={{ 
          cursor: 'pointer', 
          userSelect: 'none',
          color: isActive ? 'var(--accent-cyan)' : 'var(--text-secondary)',
          transition: 'all 0.2s',
          ...style 
        }}
      >
        <div style={{ display: 'inline-flex', alignItems: 'center', gap: '0.4rem' }}>
          <span>{label}</span>
          <span style={{ 
            display: 'inline-flex', 
            alignItems: 'center', 
            color: isActive ? 'var(--accent-cyan)' : 'var(--text-muted)',
            opacity: isActive ? 1 : 0.4,
            transition: 'opacity 0.2s'
          }}>
            {isActive ? (
              sortDirection === 'asc' ? <ChevronUp size={14} /> : <ChevronDown size={14} />
            ) : (
              <ChevronUp size={14} />
            )}
          </span>
        </div>
      </th>
    );
  };

  const pendingLicensingClients = clients.filter(c => c.status === 'pending_licensing');
  const activeClients = clients.filter(c => c.status !== 'pending_licensing');
  const corporateClients = clients.filter(c => c.accountType === 'corporate' || c.subscriptionTier?.toLowerCase().includes('corp') || !c.accountType);
  const partnerClients = clients.filter(c => c.accountType === 'partner' || c.subscriptionTier?.toLowerCase().includes('partner'));

  const pendingProvisioningCount = pendingLicensingClients.length > 0 ? pendingLicensingClients.length : users.filter(u => {
    if (u.role === 'admin' || u.role === 'superadmin' || u.role === 'root_admin') return false;
    const sanitizedPrefix = getSanitizedPrefix(u.email);
    return !clients.some(c => c.name === sanitizedPrefix);
  }).length;

  return (
    <>
      {/* Header */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '1rem' }}>
        <div>
          <h2 style={{ fontSize: '1.75rem', fontWeight: 700, margin: 0, color: '#0f172a' }}>Administrative Orchestration Panel</h2>
          <p style={{ color: 'var(--text-secondary)', fontSize: '0.92rem', margin: '0.2rem 0 0 0' }}>Deploy physically isolated container environments, manage configuration locks, and activate premium Crypto CMDB services.</p>
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
          <button 
            className="btn-secondary" 
            onClick={activeSubTab === 'analytics' ? fetchAnalytics : activeSubTab === 'licenses' ? fetchLicenses : fetchClients}
            disabled={activeSubTab === 'analytics' ? loadingAnalytics : isRefreshing}
            style={{ display: 'inline-flex', alignItems: 'center', gap: '0.4rem', borderRadius: '6px', padding: '0.45rem 0.95rem', fontSize: '0.85rem' }}
          >
            <RefreshCw size={13} className={(activeSubTab === 'analytics' ? loadingAnalytics : isRefreshing) ? 'spin' : ''} /> 
            {activeSubTab === 'analytics' ? 'Refresh Analytics' : activeSubTab === 'licenses' ? 'Refresh Licenses' : 'Refresh Registry'}
          </button>
          <button
            className="btn-secondary"
            onClick={() => setShow2faModal(true)}
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: '0.4rem',
              borderRadius: '6px',
              padding: '0.45rem 0.95rem',
              fontSize: '0.85rem',
              color: twoFaEnabled ? '#059669' : '#b45309',
              borderColor: twoFaEnabled ? 'rgba(5, 150, 105, 0.35)' : 'rgba(180, 83, 9, 0.35)',
              background: twoFaEnabled ? 'rgba(5, 150, 105, 0.07)' : 'rgba(180, 83, 9, 0.07)',
              cursor: 'pointer'
            }}
            title="Two-factor authentication for your account"
          >
            {twoFaEnabled ? <ShieldCheck size={13} /> : <ShieldAlert size={13} />}
            <span>{twoFaEnabled === null ? '2FA' : twoFaEnabled ? '2FA: On' : 'Enable 2FA'}</span>
          </button>
          {onLogout && (
            <button
              className="btn-secondary"
              onClick={onLogout}
              style={{
                display: 'inline-flex',
                alignItems: 'center',
                gap: '0.4rem',
                borderRadius: '6px',
                padding: '0.45rem 0.95rem',
                fontSize: '0.85rem',
                color: '#dc2626',
                borderColor: 'rgba(220, 38, 38, 0.35)',
                background: 'rgba(220, 38, 38, 0.072)',
                cursor: 'pointer'
              }}
              title="Log out of Super Admin session"
            >
              <LogOut size={13} />
              <span>Log Out</span>
            </button>
          )}
        </div>
      </div>

      <div style={{ display: 'flex', gap: '1.5rem', borderBottom: '1px solid var(--border-normal)', paddingBottom: '0.2rem', marginTop: '1.25rem', marginBottom: '0.5rem', overflowX: 'auto' }}>
        <button
          onClick={() => setActiveSubTab('onboarding')}
          style={{
            background: 'none',
            border: 'none',
            color: activeSubTab === 'onboarding' ? 'var(--accent-cyan)' : 'var(--text-secondary)',
            borderBottom: activeSubTab === 'onboarding' ? '2px solid var(--accent-cyan)' : '2px solid transparent',
            padding: '0.5rem 0.25rem',
            cursor: 'pointer',
            fontWeight: activeSubTab === 'onboarding' ? 600 : 500,
            fontSize: '0.92rem',
            transition: 'all 0.2s',
            outline: 'none',
            whiteSpace: 'nowrap',
            display: 'flex',
            alignItems: 'center',
            gap: '0.4rem'
          }}
        >
          <UserPlus size={16} />
          <span>User Onboarding</span>
          {pendingLicensingClients.length > 0 && (
            <span style={{ fontSize: '0.72rem', background: 'rgba(217, 119, 6, 0.16)', color: '#b45309', padding: '0.1rem 0.45rem', borderRadius: '10px', fontWeight: 700 }}>
              {pendingLicensingClients.length}
            </span>
          )}
        </button>

        <button
          onClick={() => setActiveSubTab('registry')}
          style={{
            background: 'none',
            border: 'none',
            color: activeSubTab === 'registry' ? 'var(--accent-cyan)' : 'var(--text-secondary)',
            borderBottom: activeSubTab === 'registry' ? '2px solid var(--accent-cyan)' : '2px solid transparent',
            padding: '0.5rem 0.25rem',
            cursor: 'pointer',
            fontWeight: activeSubTab === 'registry' ? 600 : 500,
            fontSize: '0.92rem',
            transition: 'all 0.2s',
            outline: 'none',
            whiteSpace: 'nowrap',
            display: 'flex',
            alignItems: 'center',
            gap: '0.4rem'
          }}
        >
          <Building size={16} />
          <span>Tenant Registry</span>
        </button>

        <button
          onClick={() => setActiveSubTab('licenses')}
          style={{
            background: 'none',
            border: 'none',
            color: activeSubTab === 'licenses' ? 'var(--accent-cyan)' : 'var(--text-secondary)',
            borderBottom: activeSubTab === 'licenses' ? '2px solid var(--accent-cyan)' : '2px solid transparent',
            padding: '0.5rem 0.25rem',
            cursor: 'pointer',
            fontWeight: activeSubTab === 'licenses' ? 600 : 500,
            fontSize: '0.92rem',
            transition: 'all 0.2s',
            outline: 'none',
            whiteSpace: 'nowrap',
            display: 'flex',
            alignItems: 'center',
            gap: '0.4rem'
          }}
        >
          <Key size={16} />
          <span>License Management</span>
          {licenses.length > 0 && (
            <span style={{ fontSize: '0.72rem', background: 'rgba(2, 132, 199, 0.135)', color: 'var(--accent-cyan)', padding: '0.1rem 0.45rem', borderRadius: '10px' }}>
              {licenses.length}
            </span>
          )}
        </button>

        <button
          onClick={() => setActiveSubTab('api_keys')}
          style={{
            background: 'none',
            border: 'none',
            color: activeSubTab === 'api_keys' ? 'var(--accent-cyan)' : 'var(--text-secondary)',
            borderBottom: activeSubTab === 'api_keys' ? '2px solid var(--accent-cyan)' : '2px solid transparent',
            padding: '0.5rem 0.25rem',
            cursor: 'pointer',
            fontWeight: activeSubTab === 'api_keys' ? 600 : 500,
            fontSize: '0.92rem',
            transition: 'all 0.2s',
            outline: 'none',
            whiteSpace: 'nowrap',
            display: 'flex',
            alignItems: 'center',
            gap: '0.4rem'
          }}
        >
          <Cpu size={16} />
          <span>API Keys</span>
        </button>

        <button
          onClick={() => setActiveSubTab('users')}
          style={{
            background: 'none',
            border: 'none',
            color: activeSubTab === 'users' ? 'var(--accent-cyan)' : 'var(--text-secondary)',
            borderBottom: activeSubTab === 'users' ? '2px solid var(--accent-cyan)' : '2px solid transparent',
            padding: '0.5rem 0.25rem',
            cursor: 'pointer',
            fontWeight: activeSubTab === 'users' ? 600 : 500,
            fontSize: '0.92rem',
            transition: 'all 0.2s',
            outline: 'none',
            whiteSpace: 'nowrap',
            display: 'flex',
            alignItems: 'center',
            gap: '0.4rem'
          }}
        >
          <Users size={16} />
          <span>Platform Operators & Super Admins</span>
          {operators.length > 0 && (
            <span style={{ fontSize: '0.72rem', background: 'rgba(2, 132, 199, 0.135)', color: 'var(--accent-cyan)', padding: '0.1rem 0.45rem', borderRadius: '10px' }}>
              {operators.length}
            </span>
          )}
        </button>

        <button
          onClick={() => setActiveSubTab('analytics')}
          style={{
            background: 'none',
            border: 'none',
            color: activeSubTab === 'analytics' ? 'var(--accent-cyan)' : 'var(--text-secondary)',
            borderBottom: activeSubTab === 'analytics' ? '2px solid var(--accent-cyan)' : '2px solid transparent',
            padding: '0.5rem 0.25rem',
            cursor: 'pointer',
            fontWeight: activeSubTab === 'analytics' ? 600 : 500,
            fontSize: '0.92rem',
            transition: 'all 0.2s',
            outline: 'none',
            whiteSpace: 'nowrap',
            display: 'flex',
            alignItems: 'center',
            gap: '0.4rem'
          }}
        >
          <Globe size={16} />
          <span>SEO & GEO Analytics</span>
        </button>
      </div>

      {errorMessage && (
        <div style={{ 
          background: 'rgba(220, 38, 38, 0.09)', 
          border: '1px solid var(--status-vulnerable)', 
          borderRadius: '6px', 
          padding: '0.75rem', 
          margin: '1rem 0',
          display: 'flex',
          alignItems: 'center',
          gap: '0.5rem',
          color: '#dc2626',
          fontSize: '0.9rem'
        }}>
          <ShieldAlert size={16} />
          <span>{errorMessage}</span>
        </div>
      )}

      {/* USER ONBOARDING SUBTAB (Partner & Corporate) */}
      {activeSubTab === 'onboarding' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem', marginTop: '1.5rem' }}>
          {/* Header Banner */}
          <div className="glass-panel" style={{ padding: '1.5rem', border: '1px solid rgba(2, 132, 199, 0.3)', borderRadius: '12px', background: 'linear-gradient(135deg, #ffffff 0%, #ffffff 100%)' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', marginBottom: '0.4rem' }}>
              <div style={{ padding: '0.5rem', borderRadius: '8px', background: 'rgba(2, 132, 199, 0.108)', border: '1px solid rgba(2, 132, 199, 0.3)' }}>
                <UserPlus size={22} color="var(--accent-cyan)" />
              </div>
              <div>
                <h3 style={{ fontSize: '1.3rem', fontWeight: 700, margin: 0, color: '#0f172a' }}>Enterprise & Partner User Onboarding</h3>
                <p style={{ color: 'var(--text-secondary)', fontSize: '0.86rem', margin: '0.2rem 0 0 0' }}>
                  Register and provision Corporate Clients and MSP Partners. Collect contact details, location, phone, and send Stripe payment links prior to cryptographic license issuance.
                </p>
              </div>
            </div>
          </div>

          {/* Success Banner */}
          {onboardSuccessData && (
            <div style={{
              background: 'rgba(5, 150, 105, 0.108)',
              border: '1px solid rgba(5, 150, 105, 0.35)',
              borderRadius: '8px',
              padding: '1.25rem',
              display: 'flex',
              flexDirection: 'column',
              gap: '0.75rem'
            }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.5rem' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', color: 'var(--status-secure)', fontWeight: 600, fontSize: '0.95rem' }}>
                  <CheckCircle2 size={18} />
                  <span>Successfully Onboarded: <strong>{onboardSuccessData.displayName || onboardSuccessData.name}</strong></span>
                  <span style={{ fontSize: '0.72rem', background: 'rgba(217, 119, 6, 0.16)', color: '#b45309', padding: '0.15rem 0.5rem', borderRadius: '4px', fontWeight: 700, border: '1px solid rgba(217, 119, 6, 0.3)' }}>
                    STATUS: PENDING LICENSING
                  </span>
                </div>
                <button
                  onClick={() => setOnboardSuccessData(null)}
                  style={{ background: 'transparent', border: 'none', color: 'var(--text-muted)', cursor: 'pointer' }}
                >
                  <X size={16} />
                </button>
              </div>

              <div style={{ fontSize: '0.84rem', color: 'var(--text-secondary)' }}>
                User credentials and tenant workspace registered. Customer ID: <strong style={{ color: '#0284c7', fontFamily: 'monospace' }}>{onboardSuccessData.customerId || 'Not assigned'}</strong>. {onboardSuccessData.stripePaymentLink ? 'Credit card payment link is ready for delivery.' : 'Payment method set to ACH / Check / Invoice.'} Proceed to License Management to issue the official post-quantum license key.
              </div>

              <div style={{ 
                display: 'flex', 
                alignItems: 'center', 
                gap: '0.5rem', 
                fontSize: '0.84rem', 
                color: '#0284c7', 
                background: 'rgba(2, 132, 199, 0.072)', 
                border: '1px solid rgba(2, 132, 199, 0.25)', 
                padding: '0.5rem 0.75rem', 
                borderRadius: '6px' 
              }}>
                <Mail size={16} />
                <span>
                  Welcome & Onboarding email dispatched from <strong>License@Quarkshield.ai</strong> to <strong>{onboardSuccessData.adminEmail || onboardAdminEmail}</strong> with organization details, Customer ID [<strong>{onboardSuccessData.customerId || 'Not assigned'}</strong>], and next steps for license key provisioning.
                </span>
              </div>

              <div style={{ display: 'flex', gap: '0.75rem', flexWrap: 'wrap', alignItems: 'center', marginTop: '0.25rem' }}>
                <button
                  onClick={() => handleProceedToIssueLicense(onboardSuccessData)}
                  className="btn-primary"
                  style={{ display: 'inline-flex', alignItems: 'center', gap: '0.4rem', fontSize: '0.82rem', padding: '0.5rem 1rem' }}
                >
                  <Key size={14} /> Proceed to Issue License Key
                </button>
                {onboardSuccessData.emailSent ? (
                  <span
                    style={{ display: 'inline-flex', alignItems: 'center', gap: '0.4rem', fontSize: '0.82rem', padding: '0.5rem 1rem', background: 'rgba(5, 150, 105, 0.108)', border: '1px solid rgba(5, 150, 105, 0.3)', borderRadius: '6px', color: '#059669' }}
                  >
                    <CheckCircle2 size={14} /> Automated Welcome Email Dispatched (Resend API)
                  </span>
                ) : null}
                {onboardSuccessData.stripePaymentLink && (
                  <button
                    onClick={() => handleCopyStripeLink(onboardSuccessData.stripePaymentLink || '')}
                    className="btn-secondary"
                    style={{ display: 'inline-flex', alignItems: 'center', gap: '0.4rem', fontSize: '0.82rem', padding: '0.5rem 1rem' }}
                  >
                    {copiedStripeLink ? <Check size={14} color="var(--status-secure)" /> : <Copy size={14} />}
                    {copiedStripeLink ? 'Stripe Link Copied!' : 'Copy Stripe Payment Link'}
                  </button>
                )}
              </div>
            </div>
          )}

          {/* Onboarding Form Card */}
          <div className="glass-panel" style={{ padding: '1.75rem', borderRadius: '12px', border: '1px solid var(--border-normal)', background: 'var(--bg-card)' }}>
            <form onSubmit={handleOnboardSubmit} style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem' }}>
              
              {/* Account Type Selection */}
              <div>
                <label style={{ display: 'block', fontSize: '0.85rem', fontWeight: 600, color: 'var(--text-secondary)', marginBottom: '0.5rem' }}>
                  Account / Tenant Type *
                </label>
                <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '1rem' }}>
                  <div
                    onClick={() => { setOnboardTier('corporate'); setOnboardSeats(100); }}
                    style={{
                      padding: '1rem',
                      borderRadius: '8px',
                      border: onboardTier === 'corporate' ? '2px solid var(--accent-cyan)' : '1px solid var(--border-normal)',
                      background: onboardTier === 'corporate' ? 'rgba(2, 132, 199, 0.072)' : 'transparent',
                      cursor: 'pointer',
                      transition: 'all 0.15s ease'
                    }}
                  >
                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontWeight: 700, color: onboardTier === 'corporate' ? 'var(--accent-cyan)' : '#0f172a', fontSize: '0.95rem' }}>
                      <Building size={18} /> Corporate Enterprise
                    </div>
                    <p style={{ margin: '0.35rem 0 0 0', fontSize: '0.78rem', color: 'var(--text-muted)' }}>
                      Dedicated corporate workspace for internal infrastructure, workstations, servers, and CI/CD repos.
                    </p>
                  </div>

                  <div
                    onClick={() => { setOnboardTier('partner'); setOnboardSeats(50); }}
                    style={{
                      padding: '1rem',
                      borderRadius: '8px',
                      border: onboardTier === 'partner' ? '2px solid rgba(2, 132, 199, 0.4)' : '1px solid var(--border-normal)',
                      background: onboardTier === 'partner' ? 'rgba(2, 132, 199, 0.072)' : 'transparent',
                      cursor: 'pointer',
                      transition: 'all 0.15s ease'
                    }}
                  >
                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontWeight: 700, color: onboardTier === 'partner' ? '#0284c7' : '#0f172a', fontSize: '0.95rem' }}>
                      <Users size={18} /> MSP Partner
                    </div>
                    <p style={{ margin: '0.35rem 0 0 0', fontSize: '0.78rem', color: 'var(--text-muted)' }}>
                      Managed Service Provider license managing multiple client fleets with delegated auditor access.
                    </p>
                  </div>
                </div>
              </div>

              {/* Organization & Contact Details */}
              <div>
                <h4 style={{ fontSize: '0.95rem', fontWeight: 600, color: '#0f172a', margin: '0 0 0.85rem 0', display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                  <Building size={15} color="var(--accent-cyan)" /> Organization & Primary Contact Information
                </h4>
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))', gap: '1rem' }}>
                  <div>
                    <label style={{ display: 'block', fontSize: '0.8rem', fontWeight: 600, color: 'var(--text-secondary)', marginBottom: '0.35rem' }}>
                      Organization / Enterprise Name *
                    </label>
                    <input
                      type="text"
                      placeholder="e.g. Example Defense Labs"
                      value={onboardOrg}
                      onChange={e => setOnboardOrg(e.target.value)}
                      required
                      style={{
                        width: '100%',
                        padding: '0.6rem 0.8rem',
                        background: 'rgba(15, 23, 42, 0.024)',
                        border: '1px solid var(--border-normal)',
                        borderRadius: '6px',
                        color: '#0f172a',
                        fontSize: '0.88rem'
                      }}
                    />
                  </div>

                  <div>
                    <label style={{ display: 'block', fontSize: '0.8rem', fontWeight: 600, color: 'var(--text-secondary)', marginBottom: '0.35rem' }}>
                      Primary Contact Full Name *
                    </label>
                    <input
                      type="text"
                      placeholder="e.g. Marcus Vance, Elena Rostova"
                      value={onboardContactName}
                      onChange={e => setOnboardContactName(e.target.value)}
                      required
                      style={{
                        width: '100%',
                        padding: '0.6rem 0.8rem',
                        background: 'rgba(15, 23, 42, 0.024)',
                        border: '1px solid var(--border-normal)',
                        borderRadius: '6px',
                        color: '#0f172a',
                        fontSize: '0.88rem'
                      }}
                    />
                  </div>

                  <div>
                    <label style={{ display: 'block', fontSize: '0.8rem', fontWeight: 600, color: 'var(--text-secondary)', marginBottom: '0.35rem' }}>
                      Contact Email Address *
                    </label>
                    <input
                      type="email"
                      placeholder="e.g. admin@example.com"
                      value={onboardAdminEmail}
                      onChange={e => setOnboardAdminEmail(e.target.value)}
                      required
                      style={{
                        width: '100%',
                        padding: '0.6rem 0.8rem',
                        background: 'rgba(15, 23, 42, 0.024)',
                        border: '1px solid var(--border-normal)',
                        borderRadius: '6px',
                        color: '#0f172a',
                        fontSize: '0.88rem'
                      }}
                    />
                  </div>

                  <div>
                    <label style={{ display: 'block', fontSize: '0.8rem', fontWeight: 600, color: 'var(--text-secondary)', marginBottom: '0.35rem' }}>
                      Contact Phone Number *
                    </label>
                    <input
                      type="tel"
                      placeholder="e.g. +1 (617) 555-0192"
                      value={onboardPhone}
                      onChange={e => setOnboardPhone(e.target.value)}
                      required
                      style={{
                        width: '100%',
                        padding: '0.6rem 0.8rem',
                        background: 'rgba(15, 23, 42, 0.024)',
                        border: '1px solid var(--border-normal)',
                        borderRadius: '6px',
                        color: '#0f172a',
                        fontSize: '0.88rem'
                      }}
                    />
                  </div>
                </div>
              </div>

              {/* Physical Location Details */}
              <div>
                <h4 style={{ fontSize: '0.95rem', fontWeight: 600, color: '#0f172a', margin: '0 0 0.85rem 0', display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                  <MapPin size={15} color="var(--accent-cyan)" /> Physical / Corporate Location
                </h4>
                <div style={{ display: 'grid', gridTemplateColumns: '2fr 1fr 1fr 1fr 1fr', gap: '0.75rem', flexWrap: 'wrap' }}>
                  <div>
                    <label style={{ display: 'block', fontSize: '0.78rem', color: 'var(--text-muted)', marginBottom: '0.3rem' }}>Street Address</label>
                    <input
                      type="text"
                      placeholder="e.g. 100 Technology Square, Suite 500"
                      value={onboardAddress}
                      onChange={e => setOnboardAddress(e.target.value)}
                      style={{ width: '100%', padding: '0.55rem 0.75rem', background: 'rgba(15, 23, 42, 0.024)', border: '1px solid var(--border-normal)', borderRadius: '6px', color: '#0f172a', fontSize: '0.85rem' }}
                    />
                  </div>
                  <div>
                    <label style={{ display: 'block', fontSize: '0.78rem', color: 'var(--text-muted)', marginBottom: '0.3rem' }}>City</label>
                    <input
                      type="text"
                      placeholder="e.g. Boston"
                      value={onboardCity}
                      onChange={e => setOnboardCity(e.target.value)}
                      style={{ width: '100%', padding: '0.55rem 0.75rem', background: 'rgba(15, 23, 42, 0.024)', border: '1px solid var(--border-normal)', borderRadius: '6px', color: '#0f172a', fontSize: '0.85rem' }}
                    />
                  </div>
                  <div>
                    <label style={{ display: 'block', fontSize: '0.78rem', color: 'var(--text-muted)', marginBottom: '0.3rem' }}>State / Prov</label>
                    <input
                      type="text"
                      placeholder="e.g. MA"
                      value={onboardState}
                      onChange={e => setOnboardState(e.target.value)}
                      style={{ width: '100%', padding: '0.55rem 0.75rem', background: 'rgba(15, 23, 42, 0.024)', border: '1px solid var(--border-normal)', borderRadius: '6px', color: '#0f172a', fontSize: '0.85rem' }}
                    />
                  </div>
                  <div>
                    <label style={{ display: 'block', fontSize: '0.78rem', color: 'var(--text-muted)', marginBottom: '0.3rem' }}>Country</label>
                    <input
                      type="text"
                      placeholder="e.g. United States"
                      value={onboardCountry}
                      onChange={e => setOnboardCountry(e.target.value)}
                      style={{ width: '100%', padding: '0.55rem 0.75rem', background: 'rgba(15, 23, 42, 0.024)', border: '1px solid var(--border-normal)', borderRadius: '6px', color: '#0f172a', fontSize: '0.85rem' }}
                    />
                  </div>
                  <div>
                    <label style={{ display: 'block', fontSize: '0.78rem', color: 'var(--text-muted)', marginBottom: '0.3rem' }}>Postal Code</label>
                    <input
                      type="text"
                      placeholder="e.g. 02139"
                      value={onboardPostalCode}
                      onChange={e => setOnboardPostalCode(e.target.value)}
                      style={{ width: '100%', padding: '0.55rem 0.75rem', background: 'rgba(15, 23, 42, 0.024)', border: '1px solid var(--border-normal)', borderRadius: '6px', color: '#0f172a', fontSize: '0.85rem' }}
                    />
                  </div>
                </div>
              </div>

              {/* Scale & Security Controls */}
              <div>
                <h4 style={{ fontSize: '0.95rem', fontWeight: 600, color: '#0f172a', margin: '0 0 0.85rem 0', display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                  <ShieldCheck size={15} color="var(--accent-cyan)" /> Allocation & Security Enforcement
                </h4>
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))', gap: '1rem' }}>
                  <div>
                    <label style={{ display: 'block', fontSize: '0.8rem', fontWeight: 600, color: 'var(--text-secondary)', marginBottom: '0.35rem' }}>
                      Authorized Endpoint Capacity
                    </label>
                    <input
                      type="number"
                      min={10}
                      max={10000}
                      value={onboardSeats}
                      onChange={e => setOnboardSeats(Number(e.target.value))}
                      style={{
                        width: '100%',
                        padding: '0.6rem 0.8rem',
                        background: 'rgba(15, 23, 42, 0.024)',
                        border: '1px solid var(--border-normal)',
                        borderRadius: '6px',
                        color: '#0f172a',
                        fontSize: '0.88rem'
                      }}
                    />
                  </div>

                  <div>
                    <label style={{ display: 'block', fontSize: '0.8rem', fontWeight: 600, color: 'var(--text-secondary)', marginBottom: '0.35rem' }}>
                      Two-Factor Authentication (2FA) Policy
                    </label>
                    <select
                      value={onboard2FAPolicy}
                      onChange={e => setOnboard2FAPolicy(e.target.value as any)}
                      style={{
                        width: '100%',
                        padding: '0.6rem 0.8rem',
                        background: 'rgba(15, 23, 42, 0.024)',
                        border: '1px solid var(--border-normal)',
                        borderRadius: '6px',
                        color: '#0f172a',
                        fontSize: '0.88rem',
                        outline: 'none'
                      }}
                    >
                      <option value="admins_only" style={{ background: '#ffffff' }}>Mandatory for Admins Only (Default)</option>
                      <option value="mandatory" style={{ background: '#ffffff' }}>Enforce for All Users (Zero-Trust)</option>
                      <option value="optional" style={{ background: '#ffffff' }}>Optional / Self-Enrolled</option>
                    </select>
                  </div>
                </div>
              </div>

              {/* Stripe Credit Card Payment Link Integration (Optional) */}
              <div style={{
                background: 'rgba(2, 132, 199, 0.036)',
                border: '1px solid rgba(2, 132, 199, 0.25)',
                borderRadius: '8px',
                padding: '1.25rem'
              }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '0.4rem', flexWrap: 'wrap' }}>
                  <CreditCard size={18} color="var(--accent-cyan)" />
                  <span style={{ fontSize: '0.95rem', fontWeight: 700, color: '#0f172a' }}>Credit Card Payment Link (Stripe)</span>
                  <span style={{ fontSize: '0.7rem', background: '#e2e8f0', color: '#475569', padding: '0.1rem 0.45rem', borderRadius: '4px', fontWeight: 700 }}>
                    OPTIONAL • ACH / CHECK / INVOICE ACCEPTED
                  </span>
                </div>
                <p style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', margin: '0 0 0.85rem 0' }}>
                  Optional Stripe payment link for credit card authorization. If corporate or partner client pays via <strong>Check, Wire, or ACH</strong>, leave this field blank.
                </p>

                <div style={{ display: 'flex', gap: '0.6rem', alignItems: 'center', flexWrap: 'wrap' }}>
                  <input
                    type="text"
                    value={onboardStripeLink}
                    placeholder="Leave blank for ACH / Check / Invoice, or enter custom Stripe checkout URL"
                    onChange={e => setOnboardStripeLink(e.target.value)}
                    style={{
                      flex: 1,
                      minWidth: '280px',
                      padding: '0.55rem 0.75rem',
                      background: 'rgba(15, 23, 42, 0.032)',
                      border: '1px solid #e2e8f0',
                      borderRadius: '6px',
                      color: 'var(--accent-cyan)',
                      fontSize: '0.82rem',
                      fontFamily: 'Consolas, Monaco, monospace'
                    }}
                  />
                  {onboardStripeLink && (
                    <>
                      <button
                        type="button"
                        onClick={() => handleCopyStripeLink(onboardStripeLink)}
                        className="btn-secondary"
                        style={{ padding: '0.5rem 0.85rem', fontSize: '0.8rem', display: 'inline-flex', alignItems: 'center', gap: '0.35rem' }}
                      >
                        {copiedStripeLink ? <Check size={13} color="var(--status-secure)" /> : <Copy size={13} />}
                        {copiedStripeLink ? 'Copied' : 'Copy Link'}
                      </button>
                      <button
                        type="button"
                        onClick={() => handleSendStripeLink(onboardAdminEmail || 'client', onboardStripeLink)}
                        className="btn-secondary"
                        style={{ padding: '0.5rem 0.85rem', fontSize: '0.8rem', display: 'inline-flex', alignItems: 'center', gap: '0.35rem' }}
                      >
                        <Send size={13} color="var(--accent-cyan)" />
                        <span>Send to Client</span>
                      </button>
                    </>
                  )}
                </div>
              </div>

              {/* Submit Action */}
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.75rem' }}>
                <button
                  type="submit"
                  disabled={onboardingLoading}
                  className="btn-primary"
                  style={{ padding: '0.65rem 1.5rem', fontSize: '0.9rem', display: 'inline-flex', alignItems: 'center', gap: '0.5rem' }}
                >
                  <UserPlus size={16} />
                  <span>{onboardingLoading ? 'Provisioning...' : 'Onboard & Provision User (Pending Licensing)'}</span>
                </button>
              </div>
            </form>
          </div>

          {/* Onboarded Directory Table */}
          <div className="glass-panel" style={{ padding: '1.5rem', borderRadius: '12px' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1rem', flexWrap: 'wrap', gap: '0.5rem' }}>
              <div>
                <h4 style={{ fontSize: '1.1rem', fontWeight: 600, color: '#0f172a', margin: 0 }}>
                  Onboarded Users & Tenant Directory
                </h4>
                <p style={{ margin: '0.2rem 0 0 0', fontSize: '0.8rem', color: 'var(--text-muted)' }}>
                  Active and pending client accounts. Users marked 'PENDING LICENSING' must receive a license key before agent reporting.
                </p>
              </div>
              <span style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
                Total Accounts: <strong>{clients.length}</strong> ({pendingLicensingClients.length} Pending License)
              </span>
            </div>

            <div style={{ overflowX: 'auto' }}>
              <table className="data-table" style={{ width: '100%', fontSize: '0.85rem' }}>
                <thead>
                  <tr>
                    <th>CUSTOMER ID</th>
                    <th>ORGANIZATION</th>
                    <th>ACCOUNT TYPE</th>
                    <th>CONTACT & PHONE</th>
                    <th>LOCATION</th>
                    <th>CAPACITY</th>
                    <th>PAYMENT MODE</th>
                    <th>STATUS</th>
                    <th style={{ textAlign: 'right' }}>ACTION</th>
                  </tr>
                </thead>
                <tbody>
                  {clients.map(c => (
                    <tr key={c.name}>
                      <td>
                        <span style={{
                          fontSize: '0.78rem',
                          fontFamily: 'monospace',
                          fontWeight: 700,
                          color: '#0284c7',
                          background: 'rgba(2, 132, 199, 0.09)',
                          padding: '0.2rem 0.45rem',
                          borderRadius: '4px',
                          border: '1px solid rgba(2, 132, 199, 0.25)',
                          whiteSpace: 'nowrap'
                        }}>
                          {c.customerId || '—'}
                        </span>
                      </td>
                      <td style={{ fontWeight: 600, color: '#0f172a' }}>
                        <div>{c.displayName || c.name}</div>
                        <div style={{ fontSize: '0.72rem', color: 'var(--text-muted)' }}>ID: {c.name}</div>
                      </td>
                      <td>
                        <span style={{
                          fontSize: '0.72rem',
                          padding: '0.15rem 0.45rem',
                          borderRadius: '4px',
                          background: c.accountType === 'partner' ? 'rgba(2, 132, 199, 0.135)' : 'rgba(124, 58, 237, 0.135)',
                          color: c.accountType === 'partner' ? '#0284c7' : '#7c3aed',
                          border: `1px solid ${c.accountType === 'partner' ? 'rgba(2, 132, 199, 0.3)' : 'rgba(124, 58, 237, 0.3)'}`
                        }}>
                          {c.accountType === 'partner' ? 'MSP Partner' : 'Corporate'}
                        </span>
                      </td>
                      <td>
                        <div style={{ color: 'var(--text-primary)' }}>{c.contactName || c.adminEmail || 'Primary Contact'}</div>
                        <div style={{ color: 'var(--text-muted)', fontSize: '0.75rem' }}>{c.phone || c.adminEmail || 'No direct phone'}</div>
                      </td>
                      <td>
                        <span style={{ color: 'var(--text-secondary)' }}>
                          {c.city ? `${c.city}, ${c.state || ''} ${c.country || ''}` : (c.country || 'Global')}
                        </span>
                      </td>
                      <td>{c.mcaLimit || 100} Nodes</td>
                      <td>
                        {c.stripePaymentStatus === 'paid' ? (
                          <span style={{ fontSize: '0.72rem', color: '#059669', background: 'rgba(5, 150, 105, 0.108)', padding: '0.15rem 0.45rem', borderRadius: '4px', border: '1px solid rgba(5, 150, 105, 0.3)', whiteSpace: 'nowrap' }}>
                            💳 Stripe Paid
                          </span>
                        ) : c.stripePaymentLink ? (
                          <span style={{ fontSize: '0.72rem', color: 'var(--accent-cyan)', background: 'rgba(2, 132, 199, 0.09)', padding: '0.15rem 0.45rem', borderRadius: '4px', whiteSpace: 'nowrap' }}>
                            💳 Card Link Sent
                          </span>
                        ) : (
                          <span style={{ fontSize: '0.72rem', color: '#475569', background: '#e2e8f0', padding: '0.15rem 0.45rem', borderRadius: '4px', border: '1px solid #e2e8f0', whiteSpace: 'nowrap' }}>
                            🏦 ACH / Check / Invoice
                          </span>
                        )}
                      </td>
                      <td>
                        {c.status === 'pending_licensing' ? (
                          <span style={{
                            color: 'var(--status-warning)',
                            fontWeight: 600,
                            fontSize: '0.76rem',
                            padding: '0.2rem 0.5rem',
                            borderRadius: '4px',
                            background: 'rgba(217, 119, 6, 0.108)',
                            border: '1px solid rgba(217, 119, 6, 0.3)',
                            whiteSpace: 'nowrap'
                          }}>
                            PENDING LICENSING
                          </span>
                        ) : (
                          <span style={{
                            color: 'var(--status-secure)',
                            fontWeight: 600,
                            fontSize: '0.76rem',
                            padding: '0.2rem 0.5rem',
                            borderRadius: '4px',
                            background: 'rgba(5, 150, 105, 0.108)',
                            border: '1px solid rgba(5, 150, 105, 0.3)',
                            whiteSpace: 'nowrap'
                          }}>
                            ACTIVE / LICENSED
                          </span>
                        )}
                      </td>
                      <td style={{ textAlign: 'right' }}>
                        {c.status === 'pending_licensing' ? (
                          <button
                            onClick={() => handleProceedToIssueLicense(c)}
                            className="btn-primary"
                            style={{ padding: '0.35rem 0.75rem', fontSize: '0.76rem', display: 'inline-flex', alignItems: 'center', gap: '0.3rem' }}
                          >
                            <Key size={13} /> Issue License
                          </button>
                        ) : (
                          <button
                            onClick={() => { setActiveSubTab('licenses'); }}
                            className="btn-secondary"
                            style={{ padding: '0.35rem 0.75rem', fontSize: '0.76rem' }}
                          >
                            View Keys
                          </button>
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

      {activeSubTab === 'registry' && (
        <>
          {/* Metrics Grid */}
          <div className="metrics-grid" style={{ gridTemplateColumns: 'repeat(5, 1fr)', gap: '1rem', marginBottom: '1.5rem', marginTop: '1.5rem' }}>
            <div className="glass-panel metric-card">
              <div className="metric-info">
                <h3>TOTAL ACTIVE CLIENTS</h3>
                <div className="metric-value" style={{ color: 'var(--accent-cyan)' }}>{clients.length}</div>
                <div className="metric-trend" style={{ color: 'var(--text-secondary)' }}>
                  Physically Isolated Tenants
                </div>
                <div style={{ fontSize: '0.74rem', color: 'var(--accent-cyan)', fontWeight: 600, marginTop: '0.35rem', display: 'flex', gap: '0.4rem', alignItems: 'center' }}>
                  <span>{corporateClients.length} Corporate</span>
                  <span style={{ color: 'var(--text-muted)' }}>•</span>
                  <span style={{ color: '#7c3aed', fontWeight: 600 }}>{partnerClients.length} Partners</span>
                </div>
              </div>
              <div className="metric-icon" style={{ color: 'var(--accent-cyan)' }}>
                <Layers size={24} />
              </div>
            </div>

            <div className="glass-panel metric-card">
              <div className="metric-info">
                <h3>ACTIVE SERVER PORTS</h3>
                <div className="metric-value" style={{ color: '#7c3aed', fontWeight: 600 }}>
                  {clients.length > 0 ? `${Math.min(...clients.map(c => c.appPort))}-${Math.max(...clients.map(c => c.appPort))}` : 'None'}
                </div>
                <div className="metric-trend" style={{ color: 'var(--text-secondary)' }}>
                  Allocated Network Channels
                </div>
              </div>
              <div className="metric-icon" style={{ color: '#7c3aed', fontWeight: 600 }}>
                <Globe size={24} />
              </div>
            </div>

            <div className="glass-panel metric-card">
              <div className="metric-info">
                <h3>REGISTERED END-USERS</h3>
                <div className="metric-value" style={{ color: 'var(--status-secure)' }}>
                  {Object.values(clientStats).reduce((sum, c) => sum + (c.userCount || 0), 0) || (clients.length > 0 ? clients.reduce((sum, c) => sum + (c.userCount || 0), 0) : 0)}
                </div>
                <div className="metric-trend" style={{ color: 'var(--text-secondary)' }}>
                  Total across active databases
                </div>
              </div>
              <div className="metric-icon" style={{ color: 'var(--status-secure)' }}>
                <Users size={24} />
              </div>
            </div>

            <div className="glass-panel metric-card">
              <div className="metric-info">
                <h3>AUDITED ASSETS COUNT</h3>
                <div className="metric-value" style={{ color: 'var(--status-warning)' }}>
                  {Object.values(clientStats).reduce((sum, c) => sum + (c.assetCount || 0), 0) || (clients.length > 0 ? clients.reduce((sum, c) => sum + (c.assetCount || 0), 0) : 0)}
                </div>
                <div className="metric-trend" style={{ color: 'var(--text-secondary)' }}>
                  Certificates, keys, and ciphers
                </div>
              </div>
              <div className="metric-icon" style={{ color: 'var(--status-warning)' }}>
                <Database size={24} />
              </div>
            </div>

            <div className="glass-panel metric-card">
              <div className="metric-info">
                <h3>PENDING LICENSING</h3>
                <div className="metric-value" style={{ color: 'var(--status-warning)' }}>{pendingLicensingClients.length}</div>
                <div className="metric-trend" style={{ color: 'var(--text-secondary)' }}>
                  Awaiting license issuance
                </div>
              </div>
              <div className="metric-icon" style={{ color: 'var(--status-warning)' }}>
                <ShieldAlert size={24} />
              </div>
            </div>
          </div>

          {/* Tenant Diagnostic Support Mirror Console */}
          <div className="glass-panel" style={{
            padding: '1.25rem 1.5rem',
            background: 'linear-gradient(135deg, rgba(234, 179, 8, 0.08) 0%, #ffffff 100%)',
            border: '1px solid rgba(234, 179, 8, 0.3)',
            borderRadius: '12px',
            marginTop: '1.25rem',
            marginBottom: '0.25rem',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            flexWrap: 'wrap',
            gap: '1rem'
          }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '1rem', minWidth: '320px', flex: 1 }}>
              <div style={{
                width: '46px',
                height: '46px',
                borderRadius: '10px',
                background: 'rgba(234, 179, 8, 0.15)',
                border: '1px solid rgba(234, 179, 8, 0.4)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                flexShrink: 0
              }}>
                <Eye size={24} color="#facc15" />
              </div>
              <div>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                  <h4 style={{ margin: 0, fontSize: '1.05rem', color: '#0f172a', fontWeight: 700 }}>
                    Tenant Diagnostic Support Mirror
                  </h4>
                  <span style={{ fontSize: '0.68rem', padding: '0.15rem 0.45rem', borderRadius: '4px', background: 'rgba(234, 179, 8, 0.2)', color: '#0f172a', fontWeight: 700, border: '1px solid rgba(234, 179, 8, 0.35)' }}>
                    SUPER ADMIN CONSOLE
                  </span>
                </div>
                <p style={{ margin: '0.25rem 0 0 0', fontSize: '0.82rem', color: 'var(--text-secondary)' }}>
                  Open a tenant's portal for troubleshooting. Without the tenant's support-access grant the mirror shows aggregate metrics only; machines, CBOM assets and findings unlock while the tenant's time-boxed window is open, and every request is audit-logged.
                </p>
              </div>
            </div>

            <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', flexWrap: 'wrap' }}>
              <select
                value={mirrorSelectedSlug}
                onChange={(e) => setMirrorSelectedSlug(e.target.value)}
                style={{
                  background: '#ffffff',
                  color: 'var(--text-primary)',
                  border: '1px solid rgba(234, 179, 8, 0.4)',
                  borderRadius: '6px',
                  padding: '0.5rem 0.85rem',
                  fontSize: '0.85rem',
                  outline: 'none',
                  minWidth: '220px'
                }}
              >
                <option value="">-- Select Tenant to Mirror --</option>
                {clients.map(c => (
                  <option key={c.name} value={c.name}>
                    {c.displayName || c.name} ({c.name}.quarkshield.ai)
                  </option>
                ))}
              </select>

              <button
                type="button"
                disabled={!mirrorSelectedSlug || !onMirrorTenant}
                onClick={() => {
                  if (mirrorSelectedSlug && onMirrorTenant) {
                    onMirrorTenant(mirrorSelectedSlug);
                  }
                }}
                style={{
                  background: mirrorSelectedSlug ? 'linear-gradient(135deg, #b45309 0%, #b45309 100%)' : 'rgba(15, 23, 42, 0.03)',
                  color: mirrorSelectedSlug ? '#0f172a' : '#475569',
                  border: mirrorSelectedSlug ? '1px solid rgba(217, 119, 6, 0.4)' : '1px solid #e2e8f0',
                  borderRadius: '6px',
                  padding: '0.5rem 1rem',
                  fontSize: '0.85rem',
                  fontWeight: 700,
                  cursor: mirrorSelectedSlug ? 'pointer' : 'not-allowed',
                  display: 'flex',
                  alignItems: 'center',
                  gap: '0.45rem',
                  boxShadow: mirrorSelectedSlug ? '0 2px 8px rgba(217, 119, 6, 0.066)' : 'none',
                  transition: 'all 0.15s'
                }}
              >
                <Eye size={15} /> Launch Support Mirror
              </button>
            </div>
          </div>

          {/* Unified Tenant Management Registry */}
          <div className="glass-panel" style={{ padding: '1.5rem', display: 'flex', flexDirection: 'column', gap: '1rem', marginTop: '1.5rem' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '1rem' }}>
              <div>
                <h3 style={{ fontSize: '1.15rem', display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '0.25rem' }}>
                  <Users size={18} color="var(--accent-cyan)" /> Administrative Tenant Registry
                </h3>
                <p style={{ fontSize: '0.88rem', color: 'var(--text-secondary)', margin: 0 }}>
                  Manage client user accounts, toggle premium CMDB services, lock/unlock configs, and deploy isolated secure nodes.
                </p>
              </div>
              
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', flexWrap: 'wrap' }}>
                {/* Alternative Pan Controls (Map-Style Smooth Pan) */}
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.35rem', background: 'rgba(15, 23, 42, 0.02)', padding: '0.25rem 0.5rem', borderRadius: '6px', border: '1px solid var(--border-normal)' }}>
                  <span style={{ fontSize: '0.72rem', color: 'var(--text-muted)', fontWeight: 500, marginRight: '0.2rem' }}>Pan View:</span>
                  <button
                    type="button"
                    onClick={() => panTable('left')}
                    style={{
                      display: 'inline-flex',
                      alignItems: 'center',
                      gap: '0.25rem',
                      padding: '0.25rem 0.55rem',
                      borderRadius: '4px',
                      background: 'rgba(15, 23, 42, 0.036)',
                      border: '1px solid var(--border-normal)',
                      color: 'var(--text-secondary)',
                      fontSize: '0.76rem',
                      cursor: 'pointer'
                    }}
                    title="Pan table to the left"
                  >
                    <ChevronLeft size={13} /> Pan Left
                  </button>
                  <button
                    type="button"
                    onClick={() => panTable('right')}
                    style={{
                      display: 'inline-flex',
                      alignItems: 'center',
                      gap: '0.25rem',
                      padding: '0.25rem 0.55rem',
                      borderRadius: '4px',
                      background: 'rgba(2, 132, 199, 0.135)',
                      border: '1px solid rgba(2, 132, 199, 0.35)',
                      color: 'var(--accent-cyan)',
                      fontSize: '0.76rem',
                      fontWeight: 600,
                      cursor: 'pointer'
                    }}
                    title="Pan table to the right"
                  >
                    Pan Right <ChevronRight size={13} />
                  </button>
                </div>

                {/* User Search Input */}
                <div style={{ position: 'relative', width: '100%', maxWidth: '280px' }}>
                  <Search 
                    size={14} 
                    style={{ 
                      position: 'absolute', 
                      left: '10px', 
                      top: '50%', 
                      transform: 'translateY(-50%)', 
                      color: 'var(--text-muted)' 
                    }} 
                  />
                  <input 
                    type="text" 
                    placeholder="Search email or workspace..." 
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    style={{
                      width: '100%',
                      padding: '0.45rem 1rem 0.45rem 2.2rem',
                      borderRadius: '6px',
                      background: 'rgba(15, 23, 42, 0.024)',
                      border: '1px solid var(--border-normal)',
                      color: 'var(--text-primary)',
                      fontSize: '0.85rem',
                      outline: 'none',
                      transition: 'border-color 0.2s'
                    }}
                    onFocus={(e) => e.target.style.borderColor = 'var(--accent-cyan)'}
                    onBlur={(e) => e.target.style.borderColor = 'var(--border-normal)'}
                  />
                </div>
              </div>
            </div>

            <div 
              ref={tableContainerRef}
              onMouseDown={handleTableMouseDown}
              onMouseMove={handleTableMouseMove}
              onMouseUp={handleTableMouseUpOrLeave}
              onMouseLeave={handleTableMouseUpOrLeave}
              style={{ 
                overflowX: 'auto',
                cursor: isPanning ? 'grabbing' : 'grab',
                userSelect: isPanning ? 'none' : 'auto',
                scrollBehavior: 'smooth',
                position: 'relative'
              }}
              title="Click & drag anywhere to pan horizontally like a map"
            >
              <table className="quark-table">
                <thead>
                  <tr>
                    {renderSortableHeader('Lock', 'row_locked', { width: '80px', textAlign: 'center' })}
                    {renderSortableHeader('User & Workspace', 'email')}
                    <th style={{ userSelect: 'none', color: 'var(--text-secondary)' }}>Role</th>
                    {renderSortableHeader('Network Channels', 'appPort')}
                    {renderSortableHeader('Database Stats', 'userCount')}
                    <th style={{ userSelect: 'none', color: 'var(--text-secondary)' }}>Active License & Scale</th>
                    {renderSortableHeader('Last Login', 'last_login')}
                    {renderSortableHeader('Orchestration Status', 'status')}
                    <th style={{ textAlign: 'center', userSelect: 'none', color: 'var(--text-secondary)' }}>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {sortedUsers.map(u => {
                    const sanitizedPrefix = getSanitizedPrefix(u.email);
                    const client = clients.find(c => 
                      (c.adminEmail && c.adminEmail.toLowerCase().trim() === u.email.toLowerCase().trim()) ||
                      c.name === sanitizedPrefix ||
                      (u.company && (c.displayName?.toLowerCase().includes(u.company.toLowerCase()) || c.name.toLowerCase().includes(u.company.toLowerCase())))
                    );
                    const stats = client ? clientStats[client.name] : null;
                    const isProvisioned = !!client;
                    const isOnline = stats ? stats.status === 'active' : (client ? client.status === 'active' : false);
                    
                    return (
                      <tr key={u.id} style={{ opacity: u.row_locked ? 0.75 : 1 }}>
                        <td style={{ textAlign: 'center', verticalAlign: 'middle' }}>
                          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', gap: '0.5rem' }}>
                            <input 
                              type="checkbox"
                              checked={u.row_locked}
                              onChange={() => handleToggleLock(u.id, u.row_locked)}
                              style={{ 
                                cursor: 'pointer',
                                width: '16px',
                                height: '16px',
                                accentColor: 'var(--accent-cyan)'
                              }}
                              title={u.row_locked ? "Click to Unlock Row" : "Click to Lock Row"}
                            />
                            {u.row_locked ? (
                              <Lock size={14} style={{ color: 'var(--status-vulnerable)' }} />
                            ) : (
                              <Unlock size={14} style={{ color: 'var(--text-muted)' }} />
                            )}
                          </div>
                        </td>
                        <td>
                          <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap' }}>
                            <span style={{ fontWeight: 600, color: 'var(--text-primary)' }}>{client?.displayName || u.company || u.email}</span>
                            {client?.customerId && (
                              <span style={{ fontSize: '0.7rem', color: '#0284c7', background: 'rgba(2, 132, 199, 0.09)', border: '1px solid rgba(2, 132, 199, 0.3)', borderRadius: '4px', padding: '0.1rem 0.35rem', fontFamily: 'var(--font-mono)' }}>
                                {client.customerId}
                              </span>
                            )}
                          </div>
                          <div style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', marginTop: '0.15rem' }}>
                            {u.email}
                          </div>
                          <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)', fontWeight: 400, marginTop: '0.1rem' }}>
                            Workspace: <span style={{ color: 'var(--accent-cyan)', fontFamily: 'var(--font-mono)' }}>{client?.name || sanitizedPrefix}</span>
                          </div>
                        </td>
                        <td>
                          <span 
                            className={`badge ${u.role === 'admin' ? 'info' : 'default'}`} 
                            style={{ 
                              fontSize: '0.72rem', 
                              padding: '0.15rem 0.45rem', 
                              textTransform: 'uppercase',
                              color: u.role === 'admin' ? '#7c3aed' : 'var(--text-secondary)',
                              borderColor: u.role === 'admin' ? 'rgba(124, 58, 237, 0.4)' : 'var(--border-normal)'
                            }}
                          >
                            {u.role}
                          </span>
                        </td>
                        <td>
                          {isProvisioned ? (
                            <div>
                              <div style={{ fontSize: '0.85rem' }}>
                                <span style={{ color: 'var(--text-muted)' }}>App:</span>{' '}
                                <a 
                                  href={window.location.protocol === 'https:'
                                    ? `${window.location.protocol}//${client.name}.${window.location.hostname.replace(/^www\./i, '')}`
                                    : `${window.location.protocol}//${window.location.hostname}:${client.appPort}`}
                                  target="_blank" 
                                  rel="noreferrer" 
                                  style={{ color: 'var(--accent-cyan)', textDecoration: 'underline', fontFamily: 'var(--font-mono)' }}
                                >
                                  {client.appPort}
                                </a>
                              </div>
                              <div style={{ fontSize: '0.85rem', marginTop: '0.1rem' }}>
                                <span style={{ color: 'var(--text-muted)' }}>DB:</span>{' '}
                                <span style={{ fontFamily: 'var(--font-mono)', color: 'var(--text-secondary)' }}>{client.dbPort}</span>
                              </div>
                            </div>
                          ) : (
                            <span style={{ color: 'var(--text-muted)', fontSize: '0.85rem', fontStyle: 'italic' }}>No active ports</span>
                          )}
                        </td>
                        <td>
                          {isProvisioned ? (
                            <div>
                              <div style={{ fontSize: '0.85rem' }}>
                                <span style={{ color: 'var(--text-muted)' }}>Users:</span>{' '}
                                <strong style={{ color: 'var(--text-primary)' }}>{stats ? stats.userCount : '0'}</strong>
                              </div>
                              <div style={{ fontSize: '0.85rem', marginTop: '0.15rem' }}>
                                <span style={{ color: 'var(--text-muted)' }} title="Discovered Cryptographic Assets, Keys and Certificates in CBOM">Crypto Assets:</span>{' '}
                                <strong style={{ color: 'var(--accent-cyan)' }}>{stats ? stats.assetCount : '0'}</strong>
                              </div>
                            </div>
                          ) : (
                            <span style={{ color: 'var(--text-muted)', fontSize: '0.85rem' }}>-</span>
                          )}
                        </td>
                        <td>
                          {(() => {
                            const matchesClient = (l: LicenseInfo) =>
                              (client?.customerId && l.customerId && l.customerId.trim().toLowerCase() === client.customerId.trim().toLowerCase()) ||
                              (l.tenantName && client?.name && l.tenantName.trim().toLowerCase() === client.name.trim().toLowerCase()) ||
                              (l.tenantName && client?.displayName && l.tenantName.trim().toLowerCase() === client.displayName.trim().toLowerCase()) ||
                              (l.contactEmail && l.contactEmail.trim().toLowerCase() === u.email.trim().toLowerCase());
                            // Prefer an ACTIVE license; only fall back to a revoked/expired one if that's all there is.
                            const matching = licenses.filter(matchesClient);
                            const activeLicense = matching.find(l => l.status === 'active') || matching[0];

                            if (activeLicense) {
                              const isLicActive = activeLicense.status === 'active';
                              const tierDisplay = activeLicense.tier === 'partner' 
                                ? 'MSP PARTNER PRO' 
                                : activeLicense.tier === 'corporate' 
                                ? 'CORPORATE ENTERPRISE' 
                                : (activeLicense.tier || 'STANDARD').toUpperCase();

                              return (
                                <div style={{ display: 'flex', flexDirection: 'column', gap: '0.25rem', minWidth: '175px' }}>
                                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', flexWrap: 'wrap' }}>
                                    <select
                                      value={activeLicense.tier === 'partner' ? 'partner' : 'corporate'}
                                      onChange={(e) => updatePlan((client?.name || activeLicense.tenantName), e.target.value, activeLicense.seats)}
                                      title={`Change plan tier (${tierDisplay}) — updates the active license + entitlement`}
                                      style={{ ...selStyle, fontSize: '0.78rem', color: activeLicense.tier === 'partner' ? '#7c3aed' : '#0284c7' }}
                                    >
                                      <option value="partner">MSP PARTNER PRO</option>
                                      <option value="corporate">CORPORATE ENTERPRISE</option>
                                    </select>
                                    <span style={{
                                      fontSize: '0.65rem',
                                      padding: '0.1rem 0.35rem',
                                      borderRadius: '4px',
                                      fontWeight: 600,
                                      background: isLicActive ? 'rgba(5, 150, 105, 0.135)' : 'rgba(220, 38, 38, 0.135)',
                                      color: isLicActive ? '#059669' : '#dc2626',
                                      border: `1px solid ${isLicActive ? 'rgba(5, 150, 105, 0.3)' : 'rgba(220, 38, 38, 0.3)'}`
                                    }}>
                                      {activeLicense.status.toUpperCase()}
                                    </span>
                                  </div>

                                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.35rem', fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
                                    <Layers size={12} style={{ color: 'var(--text-muted)' }} />
                                    <select
                                      value={String(activeLicense.seats)}
                                      onChange={(e) => updatePlan((client?.name || activeLicense.tenantName), (activeLicense.tier === 'partner' ? 'partner' : 'corporate'), Number(e.target.value))}
                                      title="Change seat capacity"
                                      style={selStyle}
                                    >
                                      {(PLAN_SEAT_OPTIONS.includes(activeLicense.seats) ? PLAN_SEAT_OPTIONS : [activeLicense.seats, ...PLAN_SEAT_OPTIONS]).map(s => (
                                        <option key={s} value={s}>{s}</option>
                                      ))}
                                    </select>
                                    <span>Nodes / Seats</span>
                                  </div>

                                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.35rem' }}>
                                    <code 
                                      onClick={() => handleCopyKey(activeLicense.licenseKey)}
                                      title="Click to copy full license key"
                                      style={{
                                        fontFamily: 'var(--font-mono)',
                                        fontSize: '0.72rem',
                                        background: 'rgba(15, 23, 42, 0.032)',
                                        padding: '0.15rem 0.35rem',
                                        borderRadius: '3px',
                                        border: '1px solid var(--border-normal)',
                                        color: 'var(--accent-cyan)',
                                        cursor: 'pointer'
                                      }}
                                    >
                                      {activeLicense.licenseKey.length > 16 
                                        ? `${activeLicense.licenseKey.substring(0, 14)}...` 
                                        : activeLicense.licenseKey}
                                    </code>
                                    <button
                                      type="button"
                                      onClick={() => handleCopyKey(activeLicense.licenseKey)}
                                      title="Copy License Key"
                                      style={{
                                        background: 'none',
                                        border: 'none',
                                        padding: '2px',
                                        cursor: 'pointer',
                                        color: copiedKey === activeLicense.licenseKey ? '#059669' : 'var(--text-muted)'
                                      }}
                                    >
                                      {copiedKey === activeLicense.licenseKey ? <Check size={12} /> : <Copy size={12} />}
                                    </button>
                                  </div>

                                  {activeLicense.expiresAt && (
                                    <div style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>
                                      Exp: {new Date(activeLicense.expiresAt).toLocaleDateString()}
                                    </div>
                                  )}
                                </div>
                              );
                            }

                            if (client) {
                              return (
                                <div style={{ display: 'flex', flexDirection: 'column', gap: '0.2rem', minWidth: '150px' }}>
                                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.35rem', flexWrap: 'wrap' }}>
                                    <select
                                      value={client.subscriptionTier === 'partner' ? 'partner' : 'corporate'}
                                      onChange={(e) => updatePlan(client.name, e.target.value, client.mcaLimit || 100)}
                                      title="Set plan tier (no license issued yet — use Issue Key to create one)"
                                      style={selStyle}
                                    >
                                      <option value="partner">MSP PARTNER PRO</option>
                                      <option value="corporate">CORPORATE ENTERPRISE</option>
                                    </select>
                                    <select
                                      value={String(client.mcaLimit || 100)}
                                      onChange={(e) => updatePlan(client.name, (client.subscriptionTier === 'partner' ? 'partner' : 'corporate'), Number(e.target.value))}
                                      title="Seat capacity"
                                      style={selStyle}
                                    >
                                      {(PLAN_SEAT_OPTIONS.includes(client.mcaLimit || 100) ? PLAN_SEAT_OPTIONS : [client.mcaLimit || 100, ...PLAN_SEAT_OPTIONS]).map(s => (
                                        <option key={s} value={s}>{s}</option>
                                      ))}
                                    </select>
                                    <span style={{ fontSize: '0.68rem', color: 'var(--text-muted)' }}>Nodes</span>
                                  </div>
                                  <button
                                    onClick={() => handleProceedToIssueLicense(client)}
                                    style={{
                                      fontSize: '0.72rem',
                                      padding: '0.2rem 0.5rem',
                                      background: 'rgba(2, 132, 199, 0.09)',
                                      border: '1px solid rgba(2, 132, 199, 0.3)',
                                      color: 'var(--accent-cyan)',
                                      borderRadius: '4px',
                                      cursor: 'pointer',
                                      alignSelf: 'flex-start',
                                      marginTop: '0.15rem'
                                    }}
                                  >
                                    + Issue Key
                                  </button>
                                </div>
                              );
                            }

                            return (
                              <div style={{ display: 'flex', alignItems: 'center', gap: '0.35rem' }}>
                                <span style={{ color: 'var(--text-muted)', fontSize: '0.8rem' }}>Unassigned</span>
                              </div>
                            );
                          })()}
                        </td>
                        <td style={{ fontSize: '0.85rem', color: 'var(--text-secondary)' }}>
                          {u.last_login ? new Date(u.last_login).toLocaleString() : <span style={{ fontStyle: 'italic', color: 'var(--text-muted)' }}>Never</span>}
                        </td>
                        <td>
                          {isProvisioned ? (
                            <span style={{ 
                              color: isOnline ? 'var(--status-secure)' : 'var(--status-vulnerable)',
                              fontWeight: 600,
                              fontSize: '0.82rem',
                              display: 'inline-flex',
                              alignItems: 'center',
                              gap: '0.25rem'
                            }}>
                              <Activity size={12} className={isOnline ? 'pulse' : ''} /> {isOnline ? 'ACTIVE' : 'OFFLINE'}
                            </span>
                          ) : (
                            <span style={{ 
                              color: 'var(--status-warning)',
                              fontWeight: 600,
                              fontSize: '0.82rem'
                            }}>
                              PENDING LICENSING
                            </span>
                          )}
                        </td>
                        <td style={{ textAlign: 'center' }}>
                          <div style={{ display: 'flex', gap: '0.4rem', justifyContent: 'center', alignItems: 'center' }}>
                            {/* Support Mirror Button (Instant Tenant Diagnostics) */}
                            {onMirrorTenant && isProvisioned && (
                              <button
                                type="button"
                                onClick={() => onMirrorTenant(sanitizedPrefix || client.name)}
                                title={`Launch Support Diagnostic Mirror for ${client?.displayName || client?.name || sanitizedPrefix}`}
                                style={{
                                  padding: '0.35rem 0.75rem',
                                  fontSize: '0.78rem',
                                  background: 'rgba(234, 179, 8, 0.15)',
                                  color: '#facc15',
                                  border: '1px solid rgba(234, 179, 8, 0.4)',
                                  borderRadius: '4px',
                                  cursor: 'pointer',
                                  display: 'inline-flex',
                                  alignItems: 'center',
                                  gap: '0.35rem',
                                  fontWeight: 600,
                                  whiteSpace: 'nowrap',
                                  transition: 'all 0.15s ease'
                                }}
                                onMouseEnter={(e) => {
                                  e.currentTarget.style.background = 'rgba(234, 179, 8, 0.25)';
                                  e.currentTarget.style.borderColor = '#facc15';
                                }}
                                onMouseLeave={(e) => {
                                  e.currentTarget.style.background = 'rgba(234, 179, 8, 0.15)';
                                  e.currentTarget.style.borderColor = 'rgba(234, 179, 8, 0.4)';
                                }}
                              >
                                <Eye size={13} /> Support Mirror
                              </button>
                            )}

                            {/* Executive Audit Reports (PDF & DOCX) */}
                            {client?.name && (
                              <div style={{ display: 'inline-flex', gap: '0.25rem' }}>
                                <button
                                  type="button"
                                  onClick={() => downloadExecutiveReport(client.name, 'pdf')}
                                  title={`Download Executive Post-Quantum Audit Report (PDF) for ${client?.displayName || client?.name}`}
                                  style={{
                                    padding: '0.35rem 0.55rem',
                                    fontSize: '0.75rem',
                                    background: 'rgba(220, 38, 38, 0.108)',
                                    color: '#dc2626',
                                    border: '1px solid rgba(220, 38, 38, 0.35)',
                                    borderRadius: '4px',
                                    cursor: 'pointer',
                                    display: 'inline-flex',
                                    alignItems: 'center',
                                    gap: '0.25rem',
                                    fontWeight: 600,
                                    whiteSpace: 'nowrap'
                                  }}
                                >
                                  <FileText size={12} /> PDF
                                </button>
                                <button
                                  type="button"
                                  onClick={() => downloadExecutiveReport(client.name, 'docx')}
                                  title={`Download Executive Post-Quantum Audit Report (DOCX) for ${client?.displayName || client?.name}`}
                                  style={{
                                    padding: '0.35rem 0.55rem',
                                    fontSize: '0.75rem',
                                    background: 'rgba(59, 130, 246, 0.12)',
                                    color: '#60a5fa',
                                    border: '1px solid rgba(59, 130, 246, 0.35)',
                                    borderRadius: '4px',
                                    cursor: 'pointer',
                                    display: 'inline-flex',
                                    alignItems: 'center',
                                    gap: '0.25rem',
                                    fontWeight: 600,
                                    whiteSpace: 'nowrap'
                                  }}
                                >
                                  <FileText size={12} /> Word
                                </button>
                              </div>
                            )}

                            {/* Deploy / Decom Button */}
                            {isProvisioned ? (
                              <button
                                onClick={() => handleDecommission(client.name)}
                                disabled={u.row_locked}
                                style={u.row_locked ? {
                                  padding: '0.35rem 0.75rem',
                                  fontSize: '0.78rem',
                                  background: 'rgba(15, 23, 42, 0.018)',
                                  color: '#475569',
                                  border: '1px solid #e2e8f0',
                                  borderRadius: '4px',
                                  cursor: 'not-allowed',
                                  whiteSpace: 'nowrap'
                                } : {
                                  padding: '0.35rem 0.75rem',
                                  fontSize: '0.78rem',
                                  color: '#dc2626',
                                  border: '1px solid rgba(220, 38, 38, 0.35)',
                                  background: 'rgba(220, 38, 38, 0.16)',
                                  borderRadius: '4px',
                                  cursor: 'pointer',
                                  whiteSpace: 'nowrap'
                                }}
                              >
                                Decom Tenant
                              </button>
                            ) : (
                              <button
                                onClick={() => handleDeployInline(u.email, sanitizedPrefix)}
                                disabled={u.row_locked}
                                style={u.row_locked ? {
                                  padding: '0.35rem 0.75rem',
                                  fontSize: '0.78rem',
                                  background: 'rgba(15, 23, 42, 0.018)',
                                  color: '#475569',
                                  border: '1px solid #e2e8f0',
                                  borderRadius: '4px',
                                  cursor: 'not-allowed',
                                  whiteSpace: 'nowrap'
                                } : {
                                  padding: '0.35rem 0.75rem',
                                  fontSize: '0.78rem',
                                  background: 'linear-gradient(135deg, #6366f1 0%, #7c3aed 100%)',
                                  color: '#0f172a',
                                  border: 'none',
                                  borderRadius: '4px',
                                  cursor: 'pointer',
                                  fontWeight: 500,
                                  whiteSpace: 'nowrap'
                                }}
                              >
                                Deploy Tenant
                              </button>
                            )}

                            {/* Make Admin / Demote to User Button */}
                            {u.role === 'admin' ? (
                              <button
                                onClick={() => handleToggleRole(u.id, 'user')}
                                disabled={u.row_locked || u.email === currentUserEmail}
                                style={(u.row_locked || u.email === currentUserEmail) ? {
                                  padding: '0.35rem 0.75rem',
                                  fontSize: '0.78rem',
                                  background: 'rgba(15, 23, 42, 0.018)',
                                  color: '#475569',
                                  border: '1px solid #e2e8f0',
                                  borderRadius: '4px',
                                  cursor: 'not-allowed',
                                  whiteSpace: 'nowrap'
                                } : {
                                  padding: '0.35rem 0.75rem',
                                  fontSize: '0.78rem',
                                  color: '#dc2626',
                                  border: '1px solid rgba(220, 38, 38, 0.35)',
                                  background: 'rgba(220, 38, 38, 0.16)',
                                  borderRadius: '4px',
                                  cursor: 'pointer',
                                  whiteSpace: 'nowrap'
                                }}
                                title={u.email === currentUserEmail ? "You cannot demote yourself" : "Demote to User"}
                              >
                                Demote User
                              </button>
                            ) : (
                              <button
                                onClick={() => handleToggleRole(u.id, 'admin')}
                                disabled={u.row_locked}
                                style={u.row_locked ? {
                                  padding: '0.35rem 0.75rem',
                                  fontSize: '0.78rem',
                                  background: 'rgba(15, 23, 42, 0.018)',
                                  color: '#475569',
                                  border: '1px solid #e2e8f0',
                                  borderRadius: '4px',
                                  cursor: 'not-allowed',
                                  whiteSpace: 'nowrap'
                                } : {
                                  padding: '0.35rem 0.75rem',
                                  fontSize: '0.78rem',
                                  background: 'linear-gradient(135deg, #7c3aed 0%, #7c3aed 100%)',
                                  color: '#0f172a',
                                  border: 'none',
                                  borderRadius: '4px',
                                  cursor: 'pointer',
                                  fontWeight: 500,
                                  whiteSpace: 'nowrap'
                                }}
                              >
                                Make Admin
                              </button>
                            )}

                            {/* Reset Password Button */}
                            <button
                              onClick={() => handleResetPassword(u.id, u.email)}
                              disabled={u.row_locked}
                              style={u.row_locked ? {
                                padding: '0.35rem 0.75rem',
                                fontSize: '0.78rem',
                                background: 'rgba(15, 23, 42, 0.018)',
                                color: '#475569',
                                border: '1px solid #e2e8f0',
                                borderRadius: '4px',
                                cursor: 'not-allowed',
                                whiteSpace: 'nowrap'
                              } : {
                                padding: '0.35rem 0.75rem',
                                fontSize: '0.78rem',
                                background: 'linear-gradient(135deg, #059669 0%, #059669 100%)',
                                color: '#0f172a',
                                border: 'none',
                                borderRadius: '4px',
                                cursor: 'pointer',
                                fontWeight: 500,
                                whiteSpace: 'nowrap'
                              }}
                            >
                              Reset Password
                            </button>

                            {/* Delete User Button */}
                            <button
                              onClick={() => setUserToDelete(u)}
                              disabled={u.row_locked || u.email === currentUserEmail}
                              style={(u.row_locked || u.email === currentUserEmail) ? {
                                padding: '0.35rem 0.75rem',
                                fontSize: '0.78rem',
                                background: 'rgba(15, 23, 42, 0.018)',
                                color: '#475569',
                                border: '1px solid #e2e8f0',
                                borderRadius: '4px',
                                cursor: 'not-allowed',
                                display: 'inline-flex',
                                alignItems: 'center',
                                gap: '0.25rem',
                                whiteSpace: 'nowrap'
                              } : {
                                padding: '0.35rem 0.75rem',
                                fontSize: '0.78rem',
                                color: '#0f172a',
                                border: '1px solid #e2e8f0',
                                background: 'rgba(15, 23, 42, 0.024)',
                                borderRadius: '4px',
                                cursor: 'pointer',
                                display: 'inline-flex',
                                alignItems: 'center',
                                gap: '0.25rem',
                                whiteSpace: 'nowrap'
                              }}
                              title={u.email === currentUserEmail ? "You cannot delete yourself" : "Permanently Delete User & Container Environment"}
                            >
                              <Trash2 size={13} /> Delete User
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                  {sortedUsers.length === 0 && (
                    <tr>
                      <td colSpan={9} style={{ textAlign: 'center', color: 'var(--text-muted)', padding: '3rem' }}>
                        {users.length === 0 
                          ? "No registered client users found in master database."
                          : "No registered client users matched your search criteria."}
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}

      {/* SEO & GEO Analytics Dashboard */}
      {activeSubTab === 'analytics' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem', marginTop: '1.5rem' }}>
          {/* Agent Downloads by OS & Geography (BILL-5) */}
          <div className="glass-panel" style={{ padding: '1.25rem', borderRadius: '14px' }}>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: '0.5rem', marginBottom: '1rem' }}>
              <h3 style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', margin: 0 }}>
                <Download size={18} color="var(--accent-cyan)" /> Agent Downloads by OS &amp; Geography
              </h3>
              <span style={{ fontSize: '0.85rem', color: 'var(--text-secondary)' }}>
                Total downloads: <strong style={{ color: 'var(--accent-cyan)' }}>{downloadData?.total ?? 0}</strong>
              </span>
            </div>

            {/* OS breakdown cards */}
            <div className="metrics-grid" style={{ gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))', marginBottom: '1.25rem' }}>
              {(['Windows', 'macOS', 'Linux', 'Other'] as const).map(osName => {
                const row = downloadData?.byOS.find(o => o.os === osName);
                const color = osName === 'Windows' ? '#38bdf8' : osName === 'macOS' ? '#c084fc' : osName === 'Linux' ? '#34d399' : '#9a92ad';
                return (
                  <div key={osName} className="glass-panel metric-card" style={{ borderLeft: `3px solid ${color}` }}>
                    <div className="metric-info">
                      <h3>{osName}</h3>
                      <div className="metric-value" style={{ color }}>{row?.count ?? 0}</div>
                      <div className="metric-trend" style={{ color: 'var(--text-secondary)' }}>downloads</div>
                    </div>
                  </div>
                );
              })}
            </div>

            {/* Recent downloads table */}
            <div style={{ overflowX: 'auto' }}>
              <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '0.8rem' }}>
                <thead>
                  <tr style={{ textAlign: 'left', color: 'var(--text-muted)', borderBottom: '1px solid var(--border-normal)' }}>
                    <th style={{ padding: '0.5rem 0.6rem' }}>When</th>
                    <th style={{ padding: '0.5rem 0.6rem' }}>OS</th>
                    <th style={{ padding: '0.5rem 0.6rem' }}>File</th>
                    <th style={{ padding: '0.5rem 0.6rem' }}>IP</th>
                    <th style={{ padding: '0.5rem 0.6rem' }}>City</th>
                    <th style={{ padding: '0.5rem 0.6rem' }}>Country</th>
                  </tr>
                </thead>
                <tbody>
                  {downloadData?.recent?.map(d => (
                    <tr key={d.id} style={{ borderBottom: '1px solid #e2e8f0' }}>
                      <td style={{ padding: '0.45rem 0.6rem', color: 'var(--text-secondary)', whiteSpace: 'nowrap' }}>{new Date(d.createdAt).toLocaleString()}</td>
                      <td style={{ padding: '0.45rem 0.6rem', fontWeight: 600 }}>{d.os}</td>
                      <td style={{ padding: '0.45rem 0.6rem', fontFamily: 'var(--font-mono)', color: 'var(--accent-cyan)' }}>{d.file}</td>
                      <td style={{ padding: '0.45rem 0.6rem', fontFamily: 'var(--font-mono)', color: 'var(--text-secondary)' }}>{d.ip || '—'}</td>
                      <td style={{ padding: '0.45rem 0.6rem' }}>{d.city || '—'}{d.region ? `, ${d.region}` : ''}</td>
                      <td style={{ padding: '0.45rem 0.6rem' }}>{d.country || '—'}</td>
                    </tr>
                  ))}
                  {(!downloadData?.recent || downloadData.recent.length === 0) && (
                    <tr><td colSpan={6} style={{ padding: '1.25rem', textAlign: 'center', color: 'var(--text-muted)' }}>
                      No agent downloads recorded yet. Downloads are tracked from /downloads once this deploys.
                    </td></tr>
                  )}
                </tbody>
              </table>
            </div>

            {/* By country */}
            {downloadData?.byCountry && downloadData.byCountry.length > 0 && (
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.5rem', marginTop: '1rem' }}>
                {downloadData.byCountry.map(c => (
                  <span key={c.country} style={{ fontSize: '0.78rem', padding: '0.25rem 0.6rem', borderRadius: '100px', background: 'rgba(2, 132, 199, 0.09)', border: '1px solid rgba(2, 132, 199, 0.25)', color: 'var(--text-secondary)' }}>
                    {c.country}: <strong style={{ color: 'var(--accent-cyan)' }}>{c.count}</strong>
                  </span>
                ))}
              </div>
            )}
          </div>

          {/* Analytics Summary Cards */}
          <div className="metrics-grid" style={{ gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))' }}>
            <div className="glass-panel metric-card">
              <div className="metric-info">
                <h3>Total Crawler Indexations</h3>
                <div className="metric-value" style={{ color: 'var(--accent-cyan)' }}>
                  {analyticsData ? analyticsData.crawlerStats.reduce((sum, c) => sum + c.hits, 0) : 0}
                </div>
                <div className="metric-trend" style={{ color: 'var(--text-secondary)' }}>
                  Search & AI Crawler Hits
                </div>
              </div>
              <div className="metric-icon" style={{ color: 'var(--accent-cyan)' }}>
                <Globe size={24} />
              </div>
            </div>

            <div className="glass-panel metric-card">
              <div className="metric-info">
                <h3>AI Citations & Referrals</h3>
                <div className="metric-value" style={{ color: '#7c3aed', fontWeight: 600 }}>
                  {analyticsData ? analyticsData.referrerStats
                    .filter(r => ['Perplexity AI', 'OpenAI Search', 'Claude'].includes(r.source))
                    .reduce((sum, r) => sum + r.hits, 0) : 0}
                </div>
                <div className="metric-trend" style={{ color: 'var(--text-secondary)' }}>
                  Ref traffic from LLM searches
                </div>
              </div>
              <div className="metric-icon" style={{ color: '#7c3aed', fontWeight: 600 }}>
                <Activity size={24} />
              </div>
            </div>

            <div className="glass-panel metric-card">
              <div className="metric-info">
                <h3>On-Page Metadata Audit</h3>
                <div className="metric-value" style={{ color: 'var(--status-secure)' }}>
                  {analyticsData ? `${analyticsData.auditReport.score}%` : '0%'}
                </div>
                <div className="metric-trend" style={{ color: 'var(--text-secondary)' }}>
                  SEO & GEO Tag Health
                </div>
              </div>
              <div className="metric-icon" style={{ color: 'var(--status-secure)' }}>
                <Layers size={24} />
              </div>
            </div>
          </div>

          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(400px, 1fr))', gap: '1.5rem' }}>
            {/* Crawler Activity Log Table */}
            <div className="glass-panel" style={{ padding: '1.5rem' }}>
              <h3 style={{ fontSize: '1.1rem', marginBottom: '1rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                <Globe size={18} color="var(--accent-cyan)" /> Crawler Indexation Activity
              </h3>
              <div style={{ overflowX: 'auto' }}>
                <table className="quark-table" style={{ width: '100%' }}>
                  <thead>
                    <tr>
                      <th style={{ color: 'var(--text-secondary)' }}>Crawler Bot</th>
                      <th style={{ color: 'var(--text-secondary)', textAlign: 'center' }}>Total Hits</th>
                      <th style={{ color: 'var(--text-secondary)', textAlign: 'right' }}>Last Crawl</th>
                    </tr>
                  </thead>
                  <tbody>
                    {analyticsData?.crawlerStats.map((bot, index) => (
                      <tr key={index}>
                        <td style={{ fontWeight: 600, color: 'var(--text-primary)' }}>{bot.name}</td>
                        <td style={{ textAlign: 'center', fontWeight: 700, color: 'var(--accent-cyan)' }}>{bot.hits}</td>
                        <td style={{ textAlign: 'right', fontSize: '0.85rem', color: 'var(--text-secondary)' }}>
                          {new Date(bot.lastActive).toLocaleString()}
                        </td>
                      </tr>
                    ))}
                    {!analyticsData?.crawlerStats?.length && (
                      <tr>
                        <td colSpan={3} style={{ textAlign: 'center', color: 'var(--text-muted)', padding: '1.5rem' }}>
                          No crawler records found.
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>

            {/* Referrals Breakdown */}
            <div className="glass-panel" style={{ padding: '1.5rem' }}>
              <h3 style={{ fontSize: '1.1rem', marginBottom: '1rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                <Activity size={18} color="#7c3aed" /> Traffic Referrals & AI Citations
              </h3>
              <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
                {analyticsData?.referrerStats.map((ref, index) => {
                  const maxHits = Math.max(...(analyticsData?.referrerStats.map(r => r.hits) || [1]));
                  const pct = (ref.hits / maxHits) * 100;
                  const isAiEngine = ['Perplexity AI', 'OpenAI Search', 'Claude'].includes(ref.source);
                  
                  return (
                    <div key={index} style={{ display: 'flex', flexDirection: 'column', gap: '0.25rem' }}>
                      <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.88rem' }}>
                        <span style={{ fontWeight: 500, color: isAiEngine ? '#7c3aed' : 'var(--text-primary)' }}>
                          {ref.source} {isAiEngine && <span style={{ fontSize: '0.75rem', background: 'rgba(124, 58, 237, 0.16)', color: '#7c3aed', fontWeight: 600, padding: '0.1rem 0.3rem', borderRadius: '4px', marginLeft: '0.3rem' }}>AI CITATION</span>}
                        </span>
                        <strong style={{ color: 'var(--text-secondary)' }}>{ref.hits} visits</strong>
                      </div>
                      <div style={{ height: '8px', background: 'rgba(15, 23, 42, 0.03)', borderRadius: '4px', overflow: 'hidden' }}>
                        <div style={{ 
                          height: '100%', 
                          width: `${pct}%`, 
                          background: isAiEngine ? 'linear-gradient(90deg, #7c3aed 0%, #7c3aed 100%)' : 'linear-gradient(90deg, var(--accent-cyan) 0%, #0891b2 100%)', 
                          borderRadius: '4px',
                          transition: 'width 0.5s ease-out'
                        }}></div>
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>

            {/* Direct Access Geo Breakdown */}
            <div className="glass-panel" style={{ padding: '1.5rem' }}>
              <h3 style={{ fontSize: '1.1rem', marginBottom: '1rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                <Globe size={18} color="var(--accent-cyan)" /> Direct Access by Location
              </h3>
              <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
                {analyticsData?.directGeoStats?.map((geo, index) => {
                  const maxHits = Math.max(...(analyticsData?.directGeoStats?.map(g => g.hits) || [1]));
                  const pct = (geo.hits / maxHits) * 100;
                  
                  return (
                    <div key={index} style={{ display: 'flex', flexDirection: 'column', gap: '0.25rem' }}>
                      <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.88rem' }}>
                        <span style={{ fontWeight: 500, color: 'var(--text-primary)', display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                          <span style={{ 
                            fontSize: '0.7rem', 
                            background: 'rgba(2, 132, 199, 0.09)', 
                            color: 'var(--accent-cyan)', 
                            padding: '0.15rem 0.35rem', 
                            borderRadius: '4px',
                            fontWeight: 'bold',
                            fontFamily: 'var(--font-mono)'
                          }}>
                            {geo.country}
                          </span>
                          <span>{geo.region}</span>
                        </span>
                        <strong style={{ color: 'var(--text-secondary)' }}>{geo.hits} visits</strong>
                      </div>
                      <div style={{ height: '8px', background: 'rgba(15, 23, 42, 0.03)', borderRadius: '4px', overflow: 'hidden' }}>
                        <div style={{ 
                          height: '100%', 
                          width: `${pct}%`, 
                          background: 'linear-gradient(90deg, #059669 0%, #059669 100%)', 
                          borderRadius: '4px',
                          transition: 'width 0.5s ease-out'
                        }}></div>
                      </div>
                    </div>
                  );
                })}
                {(!analyticsData?.directGeoStats || analyticsData.directGeoStats.length === 0) && (
                  <div style={{ textAlign: 'center', color: 'var(--text-muted)', padding: '1.5rem' }}>
                    No location telemetry records found.
                  </div>
                )}
              </div>
            </div>
          </div>

          {/* On-Page Metadata Self-Audit Report */}
          <div className="glass-panel" style={{ padding: '1.5rem' }}>
            <h3 style={{ fontSize: '1.1rem', marginBottom: '1.25rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
              <ShieldAlert size={18} color="var(--status-secure)" /> Landing Page SEO & GEO Audit Report
            </h3>
            
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))', gap: '1.5rem', alignItems: 'flex-start' }}>
              <div style={{ display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                  <span style={{ color: analyticsData?.auditReport.titlePresent ? 'var(--status-secure)' : 'var(--status-vulnerable)', fontWeight: 'bold' }}>
                    {analyticsData?.auditReport.titlePresent ? '✓' : '✗'}
                  </span>
                  <strong style={{ fontSize: '0.9rem' }}>Title Tag Status:</strong>
                  <span style={{ fontSize: '0.85rem', color: 'var(--text-secondary)' }}>
                    {analyticsData?.auditReport.titlePresent ? 'Present' : 'Missing'}
                  </span>
                </div>
                {analyticsData?.auditReport.titlePresent && (
                  <div style={{ background: 'rgba(15, 23, 42, 0.016)', padding: '0.5rem 0.75rem', borderRadius: '6px', fontSize: '0.85rem', fontFamily: 'var(--font-mono)', border: '1px solid var(--border-normal)' }}>
                    "{analyticsData.auditReport.titleValue}"
                  </div>
                )}

                <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginTop: '0.25rem' }}>
                  <span style={{ color: analyticsData?.auditReport.descriptionPresent ? 'var(--status-secure)' : 'var(--status-vulnerable)', fontWeight: 'bold' }}>
                    {analyticsData?.auditReport.descriptionPresent ? '✓' : '✗'}
                  </span>
                  <strong style={{ fontSize: '0.9rem' }}>Meta Description Tag:</strong>
                  <span style={{ fontSize: '0.85rem', color: 'var(--text-secondary)' }}>
                    {analyticsData?.auditReport.descriptionPresent ? 'Present' : 'Missing'}
                  </span>
                </div>
                {analyticsData?.auditReport.descriptionPresent && (
                  <div style={{ background: 'rgba(15, 23, 42, 0.016)', padding: '0.5rem 0.75rem', borderRadius: '6px', fontSize: '0.85rem', color: 'var(--text-secondary)', border: '1px solid var(--border-normal)' }}>
                    "{analyticsData.auditReport.descriptionValue}"
                  </div>
                )}
              </div>

              <div style={{ display: 'flex', flexDirection: 'column', gap: '0.85rem', background: 'rgba(15, 23, 42, 0.012)', padding: '1.25rem', borderRadius: '8px', border: '1px solid var(--border-normal)' }}>
                <h4 style={{ fontSize: '0.95rem', fontWeight: 600, color: '#0f172a', borderBottom: '1px solid var(--border-normal)', paddingBottom: '0.4rem', marginBottom: '0.25rem' }}>
                  Crawled Schema Checklist
                </h4>
                
                <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.88rem' }}>
                  <span>OpenGraph Meta Tags (`og:title`, etc.)</span>
                  <span style={{ color: analyticsData?.auditReport.openGraphPresent ? 'var(--status-secure)' : 'var(--status-vulnerable)', fontWeight: 'bold' }}>
                    {analyticsData?.auditReport.openGraphPresent ? '✓ Verified' : '✗ Missing'}
                  </span>
                </div>

                <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.88rem' }}>
                  <span>Twitter Card Metadata (`twitter:card`)</span>
                  <span style={{ color: analyticsData?.auditReport.twitterPresent ? 'var(--status-secure)' : 'var(--status-vulnerable)', fontWeight: 'bold' }}>
                    {analyticsData?.auditReport.twitterPresent ? '✓ Verified' : '✗ Missing'}
                  </span>
                </div>

                <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.88rem' }}>
                  <span>JSON-LD Schema (`SoftwareApplication`)</span>
                  <span style={{ color: analyticsData?.auditReport.jsonLdSoftwarePresent ? 'var(--status-secure)' : 'var(--status-vulnerable)', fontWeight: 'bold' }}>
                    {analyticsData?.auditReport.jsonLdSoftwarePresent ? '✓ Verified (GEO)' : '✗ Missing'}
                  </span>
                </div>

                <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.88rem' }}>
                  <span>JSON-LD Schema (`FAQPage`)</span>
                  <span style={{ color: analyticsData?.auditReport.jsonLdFaqPresent ? 'var(--status-secure)' : 'var(--status-vulnerable)', fontWeight: 'bold' }}>
                    {analyticsData?.auditReport.jsonLdFaqPresent ? '✓ Verified (GEO)' : '✗ Missing'}
                  </span>
                </div>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Partner & Corporate Licenses Subtab */}
      {activeSubTab === 'api_keys' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
          <div>
            <h2 style={{ fontSize: '1.15rem', fontWeight: 600, margin: '0 0 0.25rem', color: 'var(--text-primary)' }}>API Keys &amp; Integrations</h2>
            <p style={{ fontSize: '0.85rem', color: 'var(--text-secondary)', margin: 0 }}>External service keys QuarkShield uses. Saved to the database and <code>.env</code> so they persist across restarts and deploys.</p>
          </div>
          {/* Resend Cloud Mailer Status & Configuration Card */}
          <div className="glass-panel" style={{
            padding: '1rem 1.25rem',
            borderRadius: '12px',
            background: '#ffffff',
            border: '1px solid rgba(2, 132, 199, 0.25)',
            display: 'flex',
            flexDirection: 'column',
            gap: '0.75rem'
          }}>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: '0.75rem' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
                <div style={{
                  width: 10,
                  height: 10,
                  borderRadius: '50%',
                  background: mailSettings?.isConfigured ? '#059669' : '#dc2626',
                  boxShadow: mailSettings?.isConfigured ? '0 0 8px rgba(5, 150, 105, 0.12)' : '0 0 8px rgba(220, 38, 38, 0.12)'
                }} />
                <span style={{ fontWeight: 600, fontSize: '0.92rem', color: 'var(--text-primary)' }}>
                  Cloud Automated Mailer (Resend API)
                </span>
                <span style={{
                  fontSize: '0.72rem',
                  padding: '0.18rem 0.5rem',
                  borderRadius: '4px',
                  fontWeight: 600,
                  background: mailSettings?.isConfigured ? 'rgba(5, 150, 105, 0.135)' : 'rgba(220, 38, 38, 0.135)',
                  color: mailSettings?.isConfigured ? '#059669' : '#dc2626',
                  border: `1px solid ${mailSettings?.isConfigured ? 'rgba(5, 150, 105, 0.3)' : 'rgba(220, 38, 38, 0.3)'}`
                }}>
                  {mailSettings?.isConfigured ? 'AUTOMATED DELIVERY ACTIVE' : 'API KEY REQUIRED'}
                </span>
              </div>

              <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', flexWrap: 'wrap' }}>
                {mailSettings?.isConfigured && (
                  <span style={{ fontSize: '0.78rem', color: 'var(--text-secondary)', fontFamily: 'monospace' }}>
                    Key: {mailSettings.maskedKey} • Sender: {mailSettings.sender}
                  </span>
                )}
                <button
                  type="button"
                  onClick={() => setShowMailConfig(prev => !prev)}
                  className="btn-secondary"
                  style={{
                    padding: '0.35rem 0.75rem',
                    fontSize: '0.78rem',
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: '0.35rem'
                  }}
                >
                  <Mail size={13} />
                  {showMailConfig ? 'Hide Mail Settings' : (mailSettings?.isConfigured ? 'Edit Mail Key' : 'Configure Resend API Key')}
                </button>
              </div>
            </div>

            {showMailConfig && (
              <div style={{
                background: 'rgba(15, 23, 42, 0.028)',
                padding: '1rem',
                borderRadius: '8px',
                border: '1px solid #e2e8f0',
                display: 'flex',
                flexDirection: 'column',
                gap: '0.75rem'
              }}>
                <div style={{ fontSize: '0.82rem', color: 'var(--text-secondary)', lineHeight: 1.5 }}>
                  QuarkShield dispatches license activation keys directly via <strong style={{ color: '#0284c7' }}>Resend API (resend.com)</strong> without opening local email clients. Set your active Resend API Key and verified sender below:
                </div>
                <div style={{ display: 'flex', gap: '0.75rem', flexWrap: 'wrap', alignItems: 'center' }}>
                  <div style={{ position: 'relative', flex: 1, minWidth: '280px', display: 'flex', alignItems: 'center' }}>
                    <input
                      type={showResendKey ? 'text' : 'password'}
                      placeholder="Enter Resend API Key (re_...)"
                      value={resendInputKey}
                      onChange={(e) => setResendInputKey(e.target.value)}
                      style={{
                        width: '100%',
                        padding: '0.5rem 2.4rem 0.5rem 0.75rem',
                        background: 'rgba(15, 23, 42, 0.03)',
                        border: '1px solid rgba(2, 132, 199, 0.3)',
                        borderRadius: '6px',
                        color: 'var(--text-primary)',
                        fontSize: '0.85rem',
                        fontFamily: 'monospace'
                      }}
                    />
                    <button
                      type="button"
                      onClick={() => setShowResendKey(!showResendKey)}
                      title={showResendKey ? 'Hide API Key' : 'Show API Key'}
                      style={{
                        position: 'absolute',
                        right: '0.6rem',
                        background: 'transparent',
                        border: 'none',
                        color: 'var(--text-secondary)',
                        cursor: 'pointer',
                        display: 'flex',
                        alignItems: 'center',
                        padding: '2px'
                      }}
                    >
                      {showResendKey ? <EyeOff size={16} /> : <Eye size={16} />}
                    </button>
                  </div>
                  <input
                    type="text"
                    placeholder="Sender: License@quarkshield.ai"
                    value={resendInputSender}
                    onChange={(e) => setResendInputSender(e.target.value)}
                    style={{
                      width: '240px',
                      padding: '0.5rem 0.75rem',
                      background: 'rgba(15, 23, 42, 0.03)',
                      border: '1px solid #e2e8f0',
                      borderRadius: '6px',
                      color: 'var(--text-primary)',
                      fontSize: '0.85rem'
                    }}
                  />
                  <button
                    type="button"
                    onClick={handleSaveMailSettings}
                    disabled={savingMailSettings || !resendInputKey.trim()}
                    className="btn-primary"
                    style={{
                      padding: '0.5rem 1rem',
                      fontSize: '0.82rem',
                      display: 'inline-flex',
                      alignItems: 'center',
                      gap: '0.4rem',
                      background: 'linear-gradient(135deg, #0284c7 0%, #0284c7 100%)',
                      border: '1px solid rgba(2, 132, 199, 0.4)'
                    }}
                  >
                    <Send size={14} />
                    {savingMailSettings ? 'Saving...' : 'Save & Validate Key'}
                  </button>
                </div>
                {mailSaveMsg && (
                  <div style={{ fontSize: '0.82rem', color: '#059669', display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                    <Check size={14} /> {mailSaveMsg}
                  </div>
                )}
              </div>
            )}
          </div>

          {/* PQC Copilot AI Key (Gemini) Status & Configuration Card */}
          <div className="glass-panel" style={{
            padding: '1rem 1.25rem',
            borderRadius: '12px',
            background: '#ffffff',
            border: '1px solid rgba(124, 58, 237, 0.25)',
            display: 'flex',
            flexDirection: 'column',
            gap: '0.75rem'
          }}>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: '0.75rem' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
                <div style={{
                  width: 10, height: 10, borderRadius: '50%',
                  background: aiSettings?.geminiConfigured ? '#059669' : '#dc2626',
                  boxShadow: aiSettings?.geminiConfigured ? '0 0 8px rgba(5, 150, 105, 0.12)' : '0 0 8px rgba(220, 38, 38, 0.12)'
                }} />
                <span style={{ fontWeight: 600, fontSize: '0.92rem', color: 'var(--text-primary)' }}>
                  PQC Copilot AI Engine (Gemini)
                </span>
                <span style={{
                  fontSize: '0.72rem', padding: '0.18rem 0.5rem', borderRadius: '4px', fontWeight: 600,
                  background: aiSettings?.geminiConfigured ? 'rgba(5, 150, 105, 0.135)' : 'rgba(220, 38, 38, 0.135)',
                  color: aiSettings?.geminiConfigured ? '#059669' : '#dc2626',
                  border: `1px solid ${aiSettings?.geminiConfigured ? 'rgba(5, 150, 105, 0.3)' : 'rgba(220, 38, 38, 0.3)'}`
                }}>
                  {aiSettings?.geminiConfigured ? 'COPILOT ACTIVE' : 'API KEY REQUIRED'}
                </span>
              </div>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', flexWrap: 'wrap' }}>
                {aiSettings?.geminiConfigured && (
                  <span style={{ fontSize: '0.78rem', color: 'var(--text-secondary)', fontFamily: 'monospace' }}>
                    Key: {aiSettings.geminiMasked} • Model: {aiSettings.geminiModel}
                  </span>
                )}
                <button
                  type="button"
                  onClick={() => setShowAiConfig(prev => !prev)}
                  className="btn-secondary"
                  style={{ padding: '0.35rem 0.75rem', fontSize: '0.78rem', display: 'inline-flex', alignItems: 'center', gap: '0.35rem' }}
                >
                  <Cpu size={13} />
                  {showAiConfig ? 'Hide AI Settings' : (aiSettings?.geminiConfigured ? 'Edit Gemini Key' : 'Configure Gemini API Key')}
                </button>
              </div>
            </div>

            {showAiConfig && (
              <div style={{
                background: 'rgba(15, 23, 42, 0.028)', padding: '1rem', borderRadius: '8px',
                border: '1px solid #e2e8f0', display: 'flex', flexDirection: 'column', gap: '0.75rem'
              }}>
                <div style={{ fontSize: '0.82rem', color: 'var(--text-secondary)', lineHeight: 1.5 }}>
                  The PQC Copilot answers Post-Quantum Cryptography questions using <strong style={{ color: '#7c3aed', fontWeight: 600 }}>Google Gemini</strong>. Paste a Gemini API key (from <strong>aistudio.google.com</strong>). It is validated, then stored in the database and <code>.env</code> so it persists across restarts and deploys.
                </div>
                <div style={{ display: 'flex', gap: '0.75rem', flexWrap: 'wrap', alignItems: 'center' }}>
                  <div style={{ position: 'relative', flex: 1, minWidth: '280px', display: 'flex', alignItems: 'center' }}>
                    <input
                      type={showGeminiKey ? 'text' : 'password'}
                      placeholder="Enter Gemini API Key (AIza...)"
                      value={geminiInputKey}
                      onChange={(e) => setGeminiInputKey(e.target.value)}
                      style={{
                        width: '100%', padding: '0.5rem 2.4rem 0.5rem 0.75rem', background: 'rgba(15, 23, 42, 0.03)',
                        border: '1px solid rgba(124, 58, 237, 0.3)', borderRadius: '6px', color: 'var(--text-primary)',
                        fontSize: '0.85rem', fontFamily: 'monospace'
                      }}
                    />
                    <button
                      type="button"
                      onClick={() => setShowGeminiKey(!showGeminiKey)}
                      title={showGeminiKey ? 'Hide API Key' : 'Show API Key'}
                      style={{
                        position: 'absolute', right: '0.6rem', background: 'transparent', border: 'none',
                        color: 'var(--text-secondary)', cursor: 'pointer', display: 'flex', alignItems: 'center', padding: '2px'
                      }}
                    >
                      {showGeminiKey ? <EyeOff size={16} /> : <Eye size={16} />}
                    </button>
                  </div>
                  <button
                    type="button"
                    onClick={handleSaveAiSettings}
                    disabled={savingAiSettings || !geminiInputKey.trim()}
                    className="btn-primary"
                    style={{
                      padding: '0.5rem 1rem', fontSize: '0.82rem', display: 'inline-flex', alignItems: 'center', gap: '0.4rem',
                      background: 'linear-gradient(135deg, #7c3aed 0%, #7e22ce 100%)', border: '1px solid rgba(124, 58, 237, 0.4)'
                    }}
                  >
                    <Send size={14} />
                    {savingAiSettings ? 'Validating...' : 'Save & Validate Key'}
                  </button>
                </div>
                {aiSaveMsg && (
                  <div style={{ fontSize: '0.82rem', color: '#059669', display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                    <Check size={14} /> {aiSaveMsg}
                  </div>
                )}
              </div>
            )}
          </div>

        </div>
      )}

      {activeSubTab === 'licenses' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem', marginTop: '1.5rem' }}>
          {/* Metrics Grid */}
          <div className="metrics-grid" style={{ gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))' }}>
            <div className="glass-panel metric-card">
              <div className="metric-info">
                <h3>Total Active Licenses</h3>
                <div className="metric-value" style={{ color: 'var(--accent-cyan)' }}>
                  {licenses.filter(l => l.status === 'active').length}
                </div>
                <div className="metric-trend" style={{ color: 'var(--text-secondary)' }}>
                  Cryptographically Valid
                </div>
              </div>
              <div className="metric-icon" style={{ color: 'var(--accent-cyan)' }}>
                <Key size={24} />
              </div>
            </div>

            <div className="glass-panel metric-card">
              <div className="metric-info">
                <h3>Partner Evaluations</h3>
                <div className="metric-value" style={{ color: '#0284c7' }}>
                  {licenses.filter(l => l.tier === 'partner' && l.status === 'active').length}
                </div>
                <div className="metric-trend" style={{ color: 'var(--text-secondary)' }}>
                  Extended Partner Trials
                </div>
              </div>
              <div className="metric-icon" style={{ color: '#0284c7' }}>
                <Users size={24} />
              </div>
            </div>

            <div className="glass-panel metric-card">
              <div className="metric-info">
                <h3>Corporate Fleet Deployments</h3>
                <div className="metric-value" style={{ color: '#7c3aed', fontWeight: 600 }}>
                  {licenses.filter(l => (l.tier === 'corporate' || l.tier === 'corp') && l.status === 'active').length}
                </div>
                <div className="metric-trend" style={{ color: 'var(--text-secondary)' }}>
                  Production Enterprise Fleets
                </div>
              </div>
              <div className="metric-icon" style={{ color: '#7c3aed', fontWeight: 600 }}>
                <Building size={24} />
              </div>
            </div>

            <div className="glass-panel metric-card">
              <div className="metric-info">
                <h3>Authorized Endpoint Seats</h3>
                <div className="metric-value" style={{ color: 'var(--status-secure)' }}>
                  {licenses.filter(l => l.status === 'active').reduce((sum, l) => sum + (l.seats || 0), 0).toLocaleString()}
                </div>
                <div className="metric-trend" style={{ color: 'var(--text-secondary)' }}>
                  Workstations & Cloud VMs
                </div>
              </div>
              <div className="metric-icon" style={{ color: 'var(--status-secure)' }}>
                <ShieldCheck size={24} />
              </div>
            </div>

            <div className="glass-panel metric-card" style={{ borderColor: pendingLicensingClients.length > 0 ? 'rgba(217, 119, 6, 0.4)' : undefined }}>
              <div className="metric-info">
                <h3>Pending Licensing</h3>
                <div className="metric-value" style={{ color: pendingLicensingClients.length > 0 ? 'var(--status-warning)' : 'var(--text-secondary)' }}>
                  {pendingLicensingClients.length}
                </div>
                <div className="metric-trend" style={{ color: 'var(--text-secondary)' }}>
                  Awaiting License Issuance
                </div>
              </div>
              <div className="metric-icon" style={{ color: pendingLicensingClients.length > 0 ? 'var(--status-warning)' : 'var(--text-secondary)' }}>
                <Clock size={24} />
              </div>
            </div>
          </div>

          {/* Pending Licensing Queue */}
          {pendingLicensingClients.length > 0 && (
            <div className="glass-panel" style={{ padding: '1.25rem 1.5rem', background: 'rgba(217, 119, 6, 0.045)', border: '1px solid rgba(217, 119, 6, 0.3)', borderRadius: '12px' }}>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '1rem', flexWrap: 'wrap', gap: '0.75rem' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
                  <div style={{ width: 10, height: 10, borderRadius: '50%', background: 'var(--status-warning)', animation: 'pulse 1.5s infinite' }} />
                  <h3 style={{ fontSize: '1.1rem', fontWeight: 600, margin: 0, color: 'var(--status-warning)' }}>
                    Pending Licensing Queue ({pendingLicensingClients.length})
                  </h3>
                </div>
                <span style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
                  Onboarded accounts awaiting cryptographic license generation & activation
                </span>
              </div>

              <div style={{ overflowX: 'auto' }}>
                <table className="admin-table" style={{ width: '100%', borderCollapse: 'collapse', fontSize: '0.88rem' }}>
                  <thead>
                    <tr style={{ borderBottom: '1px solid #e2e8f0', textAlign: 'left', color: 'var(--text-secondary)' }}>
                      <th style={{ padding: '0.6rem 0.8rem' }}>Customer ID</th>
                      <th style={{ padding: '0.6rem 0.8rem' }}>Organization / Partner</th>
                      <th style={{ padding: '0.6rem 0.8rem' }}>Account Type</th>
                      <th style={{ padding: '0.6rem 0.8rem' }}>Contact & Location</th>
                      <th style={{ padding: '0.6rem 0.8rem' }}>Requested Seats</th>
                      <th style={{ padding: '0.6rem 0.8rem' }}>Payment Mode</th>
                      <th style={{ padding: '0.6rem 0.8rem', textAlign: 'center' }}>Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {pendingLicensingClients.map(c => (
                      <tr key={c.name} style={{ borderBottom: '1px solid #e2e8f0' }}>
                        <td style={{ padding: '0.75rem 0.8rem' }}>
                          <span style={{
                            fontSize: '0.78rem',
                            fontFamily: 'monospace',
                            fontWeight: 700,
                            color: '#0284c7',
                            background: 'rgba(2, 132, 199, 0.09)',
                            padding: '0.2rem 0.45rem',
                            borderRadius: '4px',
                            border: '1px solid rgba(2, 132, 199, 0.25)',
                            whiteSpace: 'nowrap'
                          }}>
                            {c.customerId || '—'}
                          </span>
                        </td>
                        <td style={{ padding: '0.75rem 0.8rem', fontWeight: 600, color: 'var(--text-primary)' }}>
                          {c.displayName || c.name}
                          <div style={{ fontSize: '0.75rem', color: '#475569', fontFamily: 'monospace' }}>{c.name}</div>
                        </td>
                        <td style={{ padding: '0.75rem 0.8rem' }}>
                          <span style={{
                            fontSize: '0.72rem',
                            fontWeight: 700,
                            letterSpacing: '0.04em',
                            padding: '0.2rem 0.5rem',
                            borderRadius: '4px',
                            background: c.accountType === 'partner' ? 'rgba(2, 132, 199, 0.135)' : 'rgba(124, 58, 237, 0.135)',
                            color: c.accountType === 'partner' ? '#0284c7' : '#7c3aed',
                            border: `1px solid ${c.accountType === 'partner' ? 'rgba(2, 132, 199, 0.3)' : 'rgba(124, 58, 237, 0.3)'}`
                          }}>
                            {c.accountType === 'partner' ? 'MSP PARTNER' : 'CORPORATE'}
                          </span>
                        </td>
                        <td style={{ padding: '0.75rem 0.8rem', color: 'var(--text-secondary)', fontSize: '0.82rem' }}>
                          <div style={{ color: 'var(--text-primary)', fontWeight: 500 }}>{c.contactName || 'Primary Admin'}</div>
                          <div>{c.adminEmail || 'No email'} {c.phone ? `• ${c.phone}` : ''}</div>
                          {[c.city, c.state, c.country].filter(Boolean).length > 0 && (
                            <div style={{ color: '#475569', fontSize: '0.78rem' }}>
                              📍 {[c.city, c.state, c.country].filter(Boolean).join(', ')}
                            </div>
                          )}
                        </td>
                        <td style={{ padding: '0.75rem 0.8rem', color: 'var(--text-primary)', fontWeight: 600 }}>
                          {c.mcaLimit || (c.accountType === 'partner' ? 50 : 500)} seats
                        </td>
                        <td style={{ padding: '0.75rem 0.8rem' }}>
                          {c.stripePaymentStatus === 'paid' ? (
                            <span style={{
                              fontSize: '0.72rem',
                              fontWeight: 600,
                              padding: '0.2rem 0.5rem',
                              borderRadius: '4px',
                              background: 'rgba(5, 150, 105, 0.135)',
                              color: '#059669',
                              border: '1px solid rgba(5, 150, 105, 0.3)',
                              whiteSpace: 'nowrap'
                            }}>
                              💳 Paid / Verified
                            </span>
                          ) : c.stripePaymentLink ? (
                            <span style={{
                              fontSize: '0.72rem',
                              fontWeight: 600,
                              padding: '0.2rem 0.5rem',
                              borderRadius: '4px',
                              background: 'rgba(217, 119, 6, 0.135)',
                              color: '#b45309',
                              border: '1px solid rgba(217, 119, 6, 0.3)',
                              whiteSpace: 'nowrap'
                            }}>
                              💳 Payment Link Sent
                            </span>
                          ) : (
                            <span style={{
                              fontSize: '0.72rem',
                              fontWeight: 600,
                              padding: '0.2rem 0.5rem',
                              borderRadius: '4px',
                              background: '#e2e8f0',
                              color: '#475569',
                              border: '1px solid #e2e8f0',
                              whiteSpace: 'nowrap'
                            }}>
                              🏦 ACH / Check / Invoice
                            </span>
                          )}
                        </td>
                        <td style={{ padding: '0.75rem 0.8rem', textAlign: 'center' }}>
                          <button
                            type="button"
                            onClick={() => handleProceedToIssueLicense(c)}
                            style={{
                              padding: '0.45rem 0.9rem',
                              background: 'linear-gradient(135deg, #06b6d4 0%, #3b82f6 100%)',
                              color: '#ffffff',
                              border: 'none',
                              borderRadius: '6px',
                              fontWeight: 600,
                              fontSize: '0.8rem',
                              cursor: 'pointer',
                              display: 'inline-flex',
                              alignItems: 'center',
                              gap: '0.4rem',
                              boxShadow: '0 2px 8px rgba(6, 182, 212, 0.3)'
                            }}
                          >
                            <Key size={14} /> Issue License
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* Issue New License Form Card */}
          <div className="glass-panel" style={{ padding: '1.5rem', background: 'var(--bg-card)', border: '1px solid var(--border-normal)', borderRadius: '12px' }}>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '0.5rem', flexWrap: 'wrap', gap: '0.75rem' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
                <Plus size={20} style={{ color: 'var(--accent-cyan)' }} />
                <h3 style={{ fontSize: '1.2rem', fontWeight: 600, margin: 0 }}>Issue Partner or Corporate License Key</h3>
              </div>
              <button
                type="button"
                onClick={() => {
                  setShowStripeDealModal(true);
                  fetchCustomInvites();
                  setCreatedDealUrl(null);
                  setCreatedDealId(null);
                  setInviteStatusMsg(null);
                }}
                style={{
                  background: 'linear-gradient(135deg, rgba(99, 102, 241, 0.2) 0%, rgba(124, 58, 237, 0.16) 100%)',
                  border: '1px solid rgba(124, 58, 237, 0.45)',
                  color: '#7c3aed',
                  padding: '0.45rem 0.95rem',
                  borderRadius: '7px',
                  fontSize: '0.84rem',
                  fontWeight: 700,
                  cursor: 'pointer',
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '0.45rem',
                  transition: 'all 0.2s',
                  boxShadow: '0 2px 10px rgba(124, 58, 237, 0.044)'
                }}
              >
                <CreditCard size={15} /> Create Stripe Payment Link
              </button>
            </div>
            <p style={{ color: 'var(--text-secondary)', fontSize: '0.88rem', marginBottom: '1.25rem' }}>
              Generate an HMAC-SHA256 cryptographically signed license token. Scanners can verify this token offline or link into QuarkShield Central Cloud Fleet.
            </p>

            <form onSubmit={handleGenerateLicense} style={{ display: 'flex', flexDirection: 'column', gap: '1.2rem' }}>
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))', gap: '1.2rem' }}>
                {/* Organization / Partner Name (Dropdown with Pending License support) */}
                <div>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.4rem' }}>
                    <label style={{ fontSize: '0.85rem', fontWeight: 600, color: 'var(--text-secondary)' }}>
                      Enterprise / Partner Name *
                    </label>
                    {pendingLicensingClients.length > 0 && (
                      <span style={{ fontSize: '0.75rem', color: 'var(--status-warning)', fontWeight: 600 }}>
                        {pendingLicensingClients.length} awaiting license
                      </span>
                    )}
                  </div>

                  <select
                    value={
                      selectedOnboardedSlug || 
                      (clients.find(c => c.name.toLowerCase() === licenseOrg.toLowerCase() || c.displayName?.toLowerCase() === licenseOrg.toLowerCase())?.name) ||
                      (licenseOrg ? '__custom__' : '')
                    }
                    onChange={(e) => {
                      const val = e.target.value;
                      setSelectedOnboardedSlug(val);
                      if (val === '__custom__') {
                        setLicenseOrg('');
                      } else if (val) {
                        const target = clients.find(c => c.name === val);
                        if (target) {
                          setLicenseOrg(target.displayName || target.name);
                          setLicenseTier(target.accountType === 'partner' ? 'partner' : 'corporate');
                          setLicenseSeats(target.mcaLimit || (target.accountType === 'partner' ? 50 : 500));
                          setLicenseDays(target.accountType === 'partner' ? 30 : 365);
                        }
                      } else {
                        setLicenseOrg('');
                      }
                    }}
                    required={!licenseOrg}
                    style={{
                      width: '100%',
                      padding: '0.6rem 0.8rem',
                      background: 'rgba(15, 23, 42, 0.03)',
                      border: selectedOnboardedSlug && selectedOnboardedSlug !== '__custom__' ? '1px solid var(--accent-cyan)' : '1px solid var(--border-normal)',
                      borderRadius: '6px',
                      color: 'var(--text-primary)',
                      fontSize: '0.9rem',
                      outline: 'none',
                      cursor: 'pointer'
                    }}
                  >
                    <option value="" style={{ background: '#ffffff' }}>
                      -- Select Onboarded User / Tenant --
                    </option>
                    {pendingLicensingClients.length > 0 && (
                      <optgroup label="⏳ Pending Licensing (Onboarded)">
                        {pendingLicensingClients.map(c => (
                          <option key={c.name} value={c.name} style={{ background: '#ffffff', color: '#b45309', fontWeight: 600 }}>
                            {c.displayName || c.name} (Pending Licensing) — {c.accountType === 'partner' ? 'MSP Partner' : 'Corporate'}
                          </option>
                        ))}
                      </optgroup>
                    )}
                    {clients.filter(c => c.status !== 'pending_licensing').length > 0 && (
                      <optgroup label="✅ Active / Registered Tenants">
                        {clients.filter(c => c.status !== 'pending_licensing').map(c => (
                          <option key={c.name} value={c.name} style={{ background: '#ffffff' }}>
                            {c.displayName || c.name} (Active)
                          </option>
                        ))}
                      </optgroup>
                    )}
                    <optgroup label="✏️ Manual Entry">
                      <option value="__custom__" style={{ background: '#ffffff' }}>
                        + Enter Custom Organization Name...
                      </option>
                    </optgroup>
                  </select>

                  {/* Manual input if __custom__ or if user wants to override */}
                  {(selectedOnboardedSlug === '__custom__' || (!clients.some(c => c.name === selectedOnboardedSlug) && licenseOrg)) && (
                    <input
                      type="text"
                      placeholder="Enter custom enterprise or partner name"
                      value={licenseOrg}
                      onChange={(e) => setLicenseOrg(e.target.value)}
                      required
                      style={{
                        width: '100%',
                        marginTop: '0.5rem',
                        padding: '0.6rem 0.8rem',
                        background: 'rgba(15, 23, 42, 0.03)',
                        border: '1px solid var(--accent-cyan)',
                        borderRadius: '6px',
                        color: 'var(--text-primary)',
                        fontSize: '0.9rem',
                        outline: 'none'
                      }}
                    />
                  )}

                  {/* If an onboarded pending client is selected, show details snippet */}
                  {(() => {
                    const selClient = clients.find(c => c.name === selectedOnboardedSlug);
                    if (!selClient) return null;
                    return (
                      <div style={{
                        marginTop: '0.6rem',
                        padding: '0.6rem 0.8rem',
                        borderRadius: '6px',
                        background: 'rgba(6, 182, 212, 0.07)',
                        border: '1px solid rgba(6, 182, 212, 0.25)',
                        fontSize: '0.78rem',
                        color: 'var(--text-secondary)',
                        display: 'flex',
                        flexDirection: 'column',
                        gap: '0.25rem'
                      }}>
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                          <span style={{ color: 'var(--text-primary)', fontWeight: 600 }}>
                            👤 {selClient.contactName || 'Primary Admin'} ({selClient.adminEmail || 'No email'})
                          </span>
                          <span style={{
                            fontSize: '0.7rem',
                            fontWeight: 700,
                            padding: '0.15rem 0.4rem',
                            borderRadius: '3px',
                            background: selClient.status === 'pending_licensing' ? 'rgba(217, 119, 6, 0.16)' : 'rgba(5, 150, 105, 0.16)',
                            color: selClient.status === 'pending_licensing' ? '#b45309' : '#059669'
                          }}>
                            {selClient.status === 'pending_licensing' ? 'PENDING LICENSING' : 'ACTIVE'}
                          </span>
                        </div>
                        <div>
                          📞 {selClient.phone || 'No phone'} 
                          {[selClient.city, selClient.state, selClient.country].filter(Boolean).length > 0 && (
                            <span> • 📍 {[selClient.city, selClient.state, selClient.country].filter(Boolean).join(', ')}</span>
                          )}
                        </div>
                        {selClient.stripePaymentLink && (
                          <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', color: '#0284c7' }}>
                            <CreditCard size={12} />
                            <span>Stripe Payment: {selClient.stripePaymentStatus === 'paid' ? 'Paid / Verified' : 'Checkout Link Generated'}</span>
                          </div>
                        )}
                      </div>
                    );
                  })()}

                  <div style={{ marginTop: '0.4rem', fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
                    Before issuing a license, the user/partner should be onboarded.{' '}
                    <button
                      type="button"
                      onClick={() => setActiveSubTab('onboarding')}
                      style={{
                        background: 'none',
                        border: 'none',
                        color: 'var(--accent-cyan)',
                        textDecoration: 'underline',
                        cursor: 'pointer',
                        fontSize: '0.75rem',
                        padding: 0
                      }}
                    >
                      Onboard new user here &rarr;
                    </button>
                  </div>
                </div>

                {/* Tier Selection */}
                <div>
                  <label style={{ display: 'block', fontSize: '0.85rem', fontWeight: 600, marginBottom: '0.4rem', color: 'var(--text-secondary)' }}>
                    License Tier *
                  </label>
                  <div style={{ display: 'flex', gap: '0.5rem' }}>
                    <button
                      type="button"
                      onClick={() => { setLicenseTier('partner'); setLicenseDays(30); setLicenseSeats(25); }}
                      style={{
                        flex: 1,
                        padding: '0.6rem',
                        borderRadius: '6px',
                        border: licenseTier === 'partner' ? '1px solid var(--accent-cyan)' : '1px solid var(--border-normal)',
                        background: licenseTier === 'partner' ? 'rgba(6, 182, 212, 0.15)' : 'rgba(15, 23, 42, 0.018)',
                        color: licenseTier === 'partner' ? 'var(--accent-cyan)' : 'var(--text-secondary)',
                        fontWeight: licenseTier === 'partner' ? 600 : 400,
                        cursor: 'pointer',
                        fontSize: '0.88rem'
                      }}
                    >
                      🤝 Partner Evaluation
                    </button>
                    <button
                      type="button"
                      onClick={() => { setLicenseTier('corporate'); setLicenseDays(365); setLicenseSeats(500); }}
                      style={{
                        flex: 1,
                        padding: '0.6rem',
                        borderRadius: '6px',
                        border: licenseTier === 'corporate' ? '1px solid rgba(124, 58, 237, 0.4)' : '1px solid var(--border-normal)',
                        background: licenseTier === 'corporate' ? 'rgba(124, 58, 237, 0.135)' : 'rgba(15, 23, 42, 0.018)',
                        color: licenseTier === 'corporate' ? '#7c3aed' : 'var(--text-secondary)',
                        fontWeight: licenseTier === 'corporate' ? 600 : 400,
                        cursor: 'pointer',
                        fontSize: '0.88rem'
                      }}
                    >
                      🏢 Corporate Enterprise
                    </button>
                  </div>
                </div>
              </div>

              {/* Duration Presets */}
              <div>
                <label style={{ display: 'block', fontSize: '0.85rem', fontWeight: 600, marginBottom: '0.4rem', color: 'var(--text-secondary)' }}>
                  Duration: <strong style={{ color: 'var(--text-primary)' }}>{licenseDays} Days</strong>
                </label>
                <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
                  {[14, 30, 60, 90, 180, 365].map(d => (
                    <button
                      key={d}
                      type="button"
                      onClick={() => setLicenseDays(d)}
                      style={{
                        padding: '0.4rem 0.8rem',
                        borderRadius: '6px',
                        fontSize: '0.82rem',
                        cursor: 'pointer',
                        border: licenseDays === d ? '1px solid var(--accent-cyan)' : '1px solid var(--border-normal)',
                        background: licenseDays === d ? 'rgba(6, 182, 212, 0.2)' : 'rgba(15, 23, 42, 0.018)',
                        color: licenseDays === d ? 'var(--accent-cyan)' : 'var(--text-secondary)',
                        fontWeight: licenseDays === d ? 600 : 400
                      }}
                    >
                      {d} Days {d === 365 && '★ (1 Year)'}
                    </button>
                  ))}
                </div>
              </div>

              {/* Seat Capacity Presets */}
              <div>
                <label style={{ display: 'block', fontSize: '0.85rem', fontWeight: 600, marginBottom: '0.4rem', color: 'var(--text-secondary)' }}>
                  Endpoint Seat Capacity: <strong style={{ color: 'var(--text-primary)' }}>{licenseSeats.toLocaleString()} Endpoints</strong>
                </label>
                <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
                  {[10, 25, 50, 100, 250, 500, 1000, 5000, 50000].map(s => (
                    <button
                      key={s}
                      type="button"
                      onClick={() => setLicenseSeats(s)}
                      style={{
                        padding: '0.4rem 0.8rem',
                        borderRadius: '6px',
                        fontSize: '0.82rem',
                        cursor: 'pointer',
                        border: licenseSeats === s ? '1px solid var(--accent-cyan)' : '1px solid var(--border-normal)',
                        background: licenseSeats === s ? 'rgba(6, 182, 212, 0.2)' : 'rgba(15, 23, 42, 0.018)',
                        color: licenseSeats === s ? 'var(--accent-cyan)' : 'var(--text-secondary)',
                        fontWeight: licenseSeats === s ? 600 : 400
                      }}
                    >
                      {s >= 50000 ? 'Unlimited (50k)' : `${s} Seats`}
                    </button>
                  ))}
                </div>
              </div>

              {/* Submit Button */}
              <div>
                <button
                  type="submit"
                  disabled={isGeneratingLicense || !licenseOrg.trim()}
                  className="btn-primary"
                  style={{
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: '0.5rem',
                    padding: '0.65rem 1.4rem',
                    fontSize: '0.92rem',
                    fontWeight: 600
                  }}
                >
                  <Key size={16} />
                  {isGeneratingLicense ? 'Signing Cryptographic Token...' : 'Generate Cryptographic License Key'}
                </button>
              </div>
            </form>
          </div>

          {/* Newly Generated License Modal / Card */}
          {generatedLicense && (
            <div className="glass-panel" style={{
              padding: '1.5rem',
              background: 'rgba(6, 182, 212, 0.08)',
              border: '1px solid rgba(6, 182, 212, 0.4)',
              borderRadius: '12px',
              display: 'flex',
              flexDirection: 'column',
              gap: '1rem'
            }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                  <CheckCircle2 size={20} style={{ color: 'var(--status-secure)' }} />
                  <h4 style={{ margin: 0, fontSize: '1.1rem', fontWeight: 600, color: 'var(--text-primary)' }}>
                    License Key Successfully Created for {generatedLicense.tenantName}
                  </h4>
                </div>
                <button
                  onClick={() => setGeneratedLicense(null)}
                  style={{ background: 'none', border: 'none', color: 'var(--text-secondary)', cursor: 'pointer', fontSize: '0.85rem' }}
                >
                  Dismiss
                </button>
              </div>

              <div style={{
                background: 'rgba(15, 23, 42, 0.04)',
                padding: '0.8rem 1rem',
                borderRadius: '8px',
                border: '1px solid rgba(6, 182, 212, 0.3)',
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
                gap: '1rem'
              }}>
                <code style={{ fontSize: '1.05rem', color: 'var(--accent-cyan)', fontWeight: 700, letterSpacing: '0.5px' }}>
                  {generatedLicense.licenseKey}
                </code>
                <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center' }}>
                  <button
                    onClick={() => handleCopyKey(generatedLicense.licenseKey)}
                    className="btn-secondary"
                    style={{ display: 'inline-flex', alignItems: 'center', gap: '0.4rem', padding: '0.4rem 0.8rem', fontSize: '0.82rem' }}
                  >
                    {copiedKey === generatedLicense.licenseKey ? <Check size={14} style={{ color: 'var(--status-secure)' }} /> : <Copy size={14} />}
                    {copiedKey === generatedLicense.licenseKey ? 'Copied!' : 'Copy Key'}
                  </button>
                  <button
                    onClick={() => handleSendLicenseEmail(generatedLicense)}
                    disabled={emailSendingKey === generatedLicense.licenseKey}
                    className="btn-primary"
                    style={{
                      display: 'inline-flex',
                      alignItems: 'center',
                      gap: '0.45rem',
                      padding: '0.4rem 0.85rem',
                      fontSize: '0.82rem',
                      background: 'linear-gradient(135deg, #0284c7 0%, #0284c7 100%)',
                      border: '1px solid rgba(2, 132, 199, 0.4)'
                    }}
                    title={generatedLicense.contactEmail ? `Dispatch license key to ${generatedLicense.contactEmail}` : "Send official license key to client contact from License@Quarkshield.ai"}
                  >
                    <Mail size={14} />
                    {emailSendingKey === generatedLicense.licenseKey 
                      ? 'Sending...' 
                      : (generatedLicense.contactEmail 
                          ? `✉️ Send Key to ${generatedLicense.contactEmail}` 
                          : '✉️ Send Key via Email (License@Quarkshield.ai)')}
                  </button>
                </div>
              </div>

              {emailSuccessMsg && (
                <div style={{
                  padding: '0.6rem 0.85rem',
                  borderRadius: '6px',
                  background: 'rgba(5, 150, 105, 0.135)',
                  border: '1px solid rgba(5, 150, 105, 0.4)',
                  color: '#059669',
                  fontSize: '0.82rem',
                  display: 'flex',
                  alignItems: 'center',
                  gap: '0.5rem'
                }}>
                  <CheckCircle2 size={16} />
                  <span>{emailSuccessMsg}</span>
                </div>
              )}

              <div style={{ display: 'flex', gap: '1.5rem', flexWrap: 'wrap', fontSize: '0.85rem', color: 'var(--text-secondary)' }}>
                <span>Customer ID: <strong style={{ color: '#0284c7', fontFamily: 'monospace' }}>{generatedLicense.customerId || 'Not assigned'}</strong></span>
                <span>Tier: <strong style={{ color: 'var(--text-primary)' }}>{generatedLicense.tier.toUpperCase()}</strong></span>
                <span>Seats: <strong style={{ color: 'var(--text-primary)' }}>{generatedLicense.seats} Endpoints</strong></span>
                <span>Validity: <strong style={{ color: 'var(--text-primary)' }}>{generatedLicense.durationDays} Days</strong> (Expires: {generatedLicense.expiresAt})</span>
                {generatedLicense.contactEmail && (
                  <span>Recipient: <strong style={{ color: '#059669' }}>{generatedLicense.contactName ? `${generatedLicense.contactName} (${generatedLicense.contactEmail})` : generatedLicense.contactEmail}</strong></span>
                )}
              </div>

              {/* Silent IT Deployment Snippets */}
              <div style={{ background: 'rgba(15, 23, 42, 0.024)', padding: '0.75rem 1rem', borderRadius: '6px', fontSize: '0.82rem' }}>
                <div style={{ fontWeight: 600, color: 'var(--text-primary)', marginBottom: '0.3rem' }}>
                  Enterprise Silent Deployment Command (GPO / Intune / MDM / systemd):
                </div>
                <code style={{ color: '#0284c7', display: 'block', wordBreak: 'break-all' }}>
                  {generatedLicense.intuneGuidance}
                </code>
              </div>
            </div>
          )}

          {/* Custom Deals & Payment Links Card */}
          {customInvites.length > 0 && (
            <div className="glass-panel" style={{
              padding: '1.25rem 1.5rem',
              background: '#ffffff',
              border: '1px solid rgba(124, 58, 237, 0.35)',
              borderRadius: '12px'
            }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1rem', flexWrap: 'wrap', gap: '0.75rem' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
                  <CreditCard size={18} color="#7c3aed" />
                  <h3 style={{ fontSize: '1.1rem', fontWeight: 600, margin: 0, color: '#0f172a' }}>
                    Stripe Custom Deals &amp; Bespoke Checkout Links ({customInvites.length})
                  </h3>
                  <span style={{ fontSize: '0.72rem', background: 'rgba(124, 58, 237, 0.135)', color: '#7c3aed', border: '1px solid rgba(124, 58, 237, 0.3)', padding: '0.15rem 0.5rem', borderRadius: '4px', fontWeight: 700 }}>
                    ACTIVE STRIPE INTEGRATION
                  </span>
                </div>
                <button
                  type="button"
                  onClick={() => {
                    setShowStripeDealModal(true);
                    setCreatedDealUrl(null);
                    setCreatedDealId(null);
                    setInviteStatusMsg(null);
                  }}
                  className="btn-secondary"
                  style={{
                    padding: '0.35rem 0.85rem',
                    fontSize: '0.8rem',
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: '0.4rem',
                    color: '#7c3aed', fontWeight: 600,
                    border: '1px solid rgba(124, 58, 237, 0.4)'
                  }}
                >
                  <Plus size={14} /> New Custom Deal
                </button>
              </div>

              {inviteStatusMsg && (
                <div style={{ padding: '0.6rem 0.9rem', marginBottom: '0.75rem', borderRadius: '6px', background: 'rgba(5, 150, 105, 0.108)', border: '1px solid rgba(5, 150, 105, 0.4)', color: '#059669', fontSize: '0.82rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                  <CheckCircle2 size={16} /> {inviteStatusMsg}
                </div>
              )}

              <div style={{ overflowX: 'auto' }}>
                <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '0.85rem' }}>
                  <thead>
                    <tr style={{ borderBottom: '1px solid #e2e8f0', textAlign: 'left', color: 'var(--text-secondary)', fontSize: '0.75rem', textTransform: 'uppercase' }}>
                      <th style={{ padding: '0.6rem 0.75rem' }}>Invite ID</th>
                      <th style={{ padding: '0.6rem 0.75rem' }}>Customer / Email</th>
                      <th style={{ padding: '0.6rem 0.75rem' }}>Package Description</th>
                      <th style={{ padding: '0.6rem 0.75rem' }}>Amount</th>
                      <th style={{ padding: '0.6rem 0.75rem' }}>Payment Status</th>
                      <th style={{ padding: '0.6rem 0.75rem', textAlign: 'center' }}>Checkout Link &amp; Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {customInvites.map(inv => (
                      <tr key={inv.id} style={{ borderBottom: '1px solid #e2e8f0' }}>
                        <td style={{ padding: '0.65rem 0.75rem', fontFamily: 'monospace', color: '#0284c7', fontSize: '0.78rem' }}>
                          {inv.id}
                        </td>
                        <td style={{ padding: '0.65rem 0.75rem' }}>
                          <div style={{ fontWeight: 600, color: 'var(--text-primary)' }}>{inv.customerName || 'Bespoke Client'}</div>
                          <div style={{ color: 'var(--text-muted)', fontSize: '0.78rem' }}>{inv.customerEmail}</div>
                        </td>
                        <td style={{ padding: '0.65rem 0.75rem', color: 'var(--text-secondary)', fontSize: '0.82rem' }}>
                          {inv.description}
                        </td>
                        <td style={{ padding: '0.65rem 0.75rem', fontWeight: 700, color: '#0284c7' }}>
                          ${((inv.amountCents || 0) / 100).toLocaleString()}
                          <span style={{ fontSize: '0.72rem', color: 'var(--text-muted)', fontWeight: 400, marginLeft: '0.2rem' }}>
                            {inv.recurring ? `/${inv.billingInterval || 'mo'}` : '(one-time)'}
                          </span>
                        </td>
                        <td style={{ padding: '0.65rem 0.75rem' }}>
                          {inv.status === 'paid' ? (
                            <span style={{ fontSize: '0.72rem', fontWeight: 700, background: 'rgba(5, 150, 105, 0.135)', color: '#059669', border: '1px solid rgba(5, 150, 105, 0.3)', padding: '0.15rem 0.5rem', borderRadius: '4px' }}>
                              PAID &amp; ACTIVE
                            </span>
                          ) : inv.status === 'sent' ? (
                            <span style={{ fontSize: '0.72rem', fontWeight: 700, background: 'rgba(217, 119, 6, 0.135)', color: '#b45309', border: '1px solid rgba(217, 119, 6, 0.3)', padding: '0.15rem 0.5rem', borderRadius: '4px' }}>
                              EMAIL DISPATCHED
                            </span>
                          ) : (
                            <span style={{ fontSize: '0.72rem', fontWeight: 700, background: 'rgba(2, 132, 199, 0.135)', color: '#0284c7', border: '1px solid rgba(2, 132, 199, 0.3)', padding: '0.15rem 0.5rem', borderRadius: '4px' }}>
                              LINK CREATED
                            </span>
                          )}
                        </td>
                        <td style={{ padding: '0.65rem 0.75rem', textAlign: 'center' }}>
                          <div style={{ display: 'inline-flex', alignItems: 'center', gap: '0.4rem' }}>
                            {inv.checkoutUrl && (
                              <button
                                type="button"
                                onClick={() => {
                                  navigator.clipboard.writeText(inv.checkoutUrl);
                                  setInviteStatusMsg(`Copied checkout link for ${inv.customerEmail}`);
                                  setTimeout(() => setInviteStatusMsg(null), 3000);
                                }}
                                className="btn-secondary"
                                style={{ padding: '0.3rem 0.6rem', fontSize: '0.75rem', display: 'inline-flex', alignItems: 'center', gap: '0.3rem' }}
                                title="Copy Stripe Checkout URL"
                              >
                                <Copy size={12} /> Copy Link
                              </button>
                            )}
                            <button
                              type="button"
                              onClick={() => handleSendInviteEmail(inv.id)}
                              disabled={sendingInviteId === inv.id}
                              className="btn-primary"
                              style={{
                                padding: '0.3rem 0.65rem',
                                fontSize: '0.75rem',
                                display: 'inline-flex',
                                alignItems: 'center',
                                gap: '0.3rem',
                                background: 'linear-gradient(135deg, #0284c7 0%, #0284c7 100%)',
                                border: '1px solid rgba(2, 132, 199, 0.4)'
                              }}
                              title="Dispatch or resend invoice email with Stripe checkout link"
                            >
                              <Send size={12} /> {sendingInviteId === inv.id ? 'Sending...' : 'Send Email'}
                            </button>
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* Active Licenses Directory Table (Collapsible Organization Groups) */}
          <div className="glass-panel" style={{ padding: '1.5rem', background: 'var(--bg-card)', border: '1px solid var(--border-normal)', borderRadius: '12px' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '1rem', marginBottom: '1.25rem' }}>
              <div>
                <h3 style={{ fontSize: '1.2rem', fontWeight: 600, margin: 0 }}>
                  Active & Registered Licenses ({licenses.length})
                </h3>
                <p style={{ color: 'var(--text-secondary)', fontSize: '0.85rem', margin: '0.25rem 0 0 0' }}>
                  {groupedLicenses.length} Client Organizations ({groupedLicenses.filter(g => g.tier === 'corporate' || g.tier === 'corp').length} Corporate • {groupedLicenses.filter(g => g.tier === 'partner').length} Partners) • Click any organization row or use Expand All to view its sub-license keys and enrolled workstations (Mac, Windows, Linux) consuming seats.
                </p>
              </div>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', flexWrap: 'wrap' }}>
                <button
                  onClick={() => {
                    const allExp = groupedLicenses.length > 0 && groupedLicenses.every(g => !!expandedLicenseOrgs[g.orgKey]);
                    toggleAllLicenseOrgs(!allExp);
                  }}
                  className="btn-secondary"
                  style={{
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: '0.4rem',
                    padding: '0.45rem 0.85rem',
                    fontSize: '0.8rem',
                    borderRadius: '6px',
                    background: 'rgba(2, 132, 199, 0.072)',
                    border: '1px solid rgba(2, 132, 199, 0.25)',
                    color: '#0284c7',
                    cursor: 'pointer',
                    fontWeight: 500
                  }}
                >
                  {groupedLicenses.length > 0 && groupedLicenses.every(g => !!expandedLicenseOrgs[g.orgKey]) ? (
                    <>
                      <ChevronUp size={14} />
                      <span>Collapse All</span>
                    </>
                  ) : (
                    <>
                      <ChevronDown size={14} />
                      <span>Expand All</span>
                    </>
                  )}
                </button>
                <div style={{ position: 'relative', width: '260px' }}>
                  <Search size={15} style={{ position: 'absolute', left: '10px', top: '50%', transform: 'translateY(-50%)', color: 'var(--text-muted)' }} />
                  <input
                    type="text"
                    placeholder="Search org, key, or contact..."
                    value={licenseFilter}
                    onChange={(e) => setLicenseFilter(e.target.value)}
                    style={{
                      width: '100%',
                      padding: '0.5rem 0.8rem 0.5rem 2rem',
                      background: 'rgba(15, 23, 42, 0.03)',
                      border: '1px solid var(--border-normal)',
                      borderRadius: '6px',
                      color: 'var(--text-primary)',
                      fontSize: '0.85rem',
                      outline: 'none'
                    }}
                  />
                </div>
              </div>
            </div>

            <div style={{ overflowX: 'auto' }}>
              <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '0.88rem' }}>
                <thead>
                  <tr style={{ borderBottom: '1px solid var(--border-normal)', textAlign: 'left', color: 'var(--text-secondary)' }}>
                    <th style={{ padding: '0.75rem', width: '36px' }}></th>
                    <th style={{ padding: '0.75rem' }}>Customer ID</th>
                    <th style={{ padding: '0.75rem' }}>Organization / Partner</th>
                    <th style={{ padding: '0.75rem' }}>Primary Contact</th>
                    <th style={{ padding: '0.75rem' }}>Tier</th>
                    <th style={{ padding: '0.75rem' }}>Sub-Licenses</th>
                    <th style={{ padding: '0.75rem' }}>Total Seats</th>
                    <th style={{ padding: '0.75rem' }}>Status</th>
                    <th style={{ padding: '0.75rem', textAlign: 'center' }}>Threat Model</th>
                    <th style={{ padding: '0.75rem', textAlign: 'center' }}>QSG</th>
                    <th style={{ padding: '0.75rem', textAlign: 'center' }}>Cert Automation</th>
                    <th style={{ padding: '0.75rem', textAlign: 'right' }}>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredLicenseGroups.map(group => {
                    const isExpanded = (licenseFilter && licenseFilter.trim().length > 1) || !!expandedLicenseOrgs[group.orgKey];
                    const isCorp = group.tier === 'corporate' || group.tier === 'corp';

                    // Threat & Risk Graph (Risk Assurance add-on) state for this org.
                    const orgClient = clients.find(c =>
                      c.name.toLowerCase() === (group.tenantName || '').toLowerCase()
                      || c.name.replace(/-/g, '').toLowerCase() === (group.tenantName || '').replace(/-/g, '').toLowerCase());
                    const tmEnabled = (orgClient?.planAddons || []).map(a => String(a).toLowerCase()).includes('risk_assurance');
                    const enterpriseClass = ['enterprise', 'corporate', 'corp', 'partner'];
                    const tmEligible = enterpriseClass.includes(String(group.tier || '').toLowerCase())
                      || enterpriseClass.includes(String(orgClient?.subscriptionTier || '').toLowerCase());
                    const tmBusy = togglingAddonOrg === group.orgKey;

                    // QSG posture add-on (external control-plane read access). Available to any
                    // licensed tenant — no Enterprise gate — and independent of Threat Model.
                    const qsgEnabled = (orgClient?.planAddons || []).map(a => String(a).toLowerCase()).includes('qsg_posture');
                    const qsgBusy = togglingQsgOrg === group.orgKey;
                    const qsgGenBusy = generatingQsgOrg === group.orgKey;

                    return (
                      <React.Fragment key={group.orgKey}>
                        {/* Collapsible Organization Parent Row */}
                        <tr
                          onClick={() => toggleLicenseOrg(group.orgKey)}
                          style={{
                            borderBottom: isExpanded ? 'none' : '1px solid #e2e8f0',
                            background: isExpanded ? 'rgba(2, 132, 199, 0.045)' : 'transparent',
                            cursor: 'pointer',
                            transition: 'background 0.15s ease'
                          }}
                          className="hover-highlight"
                        >
                          <td style={{ padding: '0.75rem 0.5rem 0.75rem 0.75rem', textAlign: 'center' }}>
                            <div style={{
                              display: 'inline-flex',
                              alignItems: 'center',
                              justifyContent: 'center',
                              width: '24px',
                              height: '24px',
                              borderRadius: '4px',
                              background: isExpanded ? 'rgba(2, 132, 199, 0.135)' : 'rgba(15, 23, 42, 0.024)',
                              color: isExpanded ? '#0284c7' : 'var(--text-muted)',
                              transition: 'all 0.2s ease'
                            }}>
                              <ChevronRight
                                size={15}
                                style={{
                                  transform: isExpanded ? 'rotate(90deg)' : 'rotate(0deg)',
                                  transition: 'transform 0.2s ease'
                                }}
                              />
                            </div>
                          </td>
                          <td style={{ padding: '0.75rem' }}>
                            <span style={{
                              fontSize: '0.78rem',
                              fontFamily: 'monospace',
                              fontWeight: 700,
                              color: '#0284c7',
                              background: 'rgba(2, 132, 199, 0.09)',
                              padding: '0.2rem 0.5rem',
                              borderRadius: '4px',
                              border: '1px solid rgba(2, 132, 199, 0.25)',
                              whiteSpace: 'nowrap'
                            }}>
                              {group.customerId}
                            </span>
                          </td>
                          <td style={{ padding: '0.75rem', fontWeight: 600, color: 'var(--text-primary)' }}>
                            <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem' }}>
                              <span>{group.tenantName}</span>
                              {group.subLicenses.length > 1 && (
                                <span style={{
                                  fontSize: '0.7rem',
                                  padding: '0.1rem 0.35rem',
                                  borderRadius: '3px',
                                  background: 'rgba(2, 132, 199, 0.135)',
                                  color: '#0284c7',
                                  fontWeight: 500
                                }}>
                                  MSP Multi-Key
                                </span>
                              )}
                            </div>
                          </td>
                          <td style={{ padding: '0.75rem', color: 'var(--text-secondary)', fontSize: '0.82rem' }}>
                            {group.contactEmail ? (
                              <div>
                                <div style={{ color: 'var(--text-primary)', fontWeight: 500 }}>{group.contactName || 'Primary Admin'}</div>
                                <div style={{ color: '#0284c7', fontSize: '0.75rem' }}>{group.contactEmail}</div>
                              </div>
                            ) : (
                              <span style={{ color: 'var(--text-dim)', fontStyle: 'italic' }}>Shared tenant admin</span>
                            )}
                          </td>
                          <td style={{ padding: '0.75rem' }}>
                            <span style={{
                              fontSize: '0.75rem',
                              padding: '0.2rem 0.5rem',
                              borderRadius: '4px',
                              fontWeight: 600,
                              textTransform: 'uppercase',
                              background: isCorp ? 'rgba(124, 58, 237, 0.135)' : 'rgba(6, 182, 212, 0.15)',
                              color: isCorp ? '#7c3aed' : '#0284c7',
                              border: isCorp ? '1px solid rgba(124, 58, 237, 0.3)' : '1px solid rgba(6, 182, 212, 0.3)'
                            }}>
                              {isCorp ? 'CORPORATE' : 'PARTNER'}
                            </span>
                          </td>
                          <td style={{ padding: '0.75rem' }}>
                            <span style={{
                              fontSize: '0.78rem',
                              fontWeight: 600,
                              padding: '0.2rem 0.55rem',
                              borderRadius: '12px',
                              background: group.subLicenses.length > 1 ? 'rgba(2, 132, 199, 0.16)' : 'rgba(15, 23, 42, 0.036)',
                              color: group.subLicenses.length > 1 ? '#0284c7' : 'var(--text-secondary)',
                              border: group.subLicenses.length > 1 ? '1px solid rgba(2, 132, 199, 0.35)' : '1px solid #e2e8f0',
                              display: 'inline-flex',
                              alignItems: 'center',
                              gap: '0.35rem'
                            }}>
                              <Key size={11} />
                              {group.subLicenses.length} Sub-License{group.subLicenses.length !== 1 ? 's' : ''}
                            </span>
                          </td>
                          <td style={{ padding: '0.75rem' }}>
                            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.3rem' }}>
                              <div style={{ display: 'flex', alignItems: 'baseline', gap: '0.35rem' }}>
                                <span style={{
                                  fontWeight: 700,
                                  color: group.totalSeats === 0 ? 'var(--text-muted)' : (group.usedSeats > 0 ? '#0284c7' : 'var(--text-primary)'),
                                  fontSize: '0.88rem'
                                }}>
                                  {group.usedSeats} / {group.totalSeats > 0 ? group.totalSeats.toLocaleString() : '—'}
                                </span>
                                <span style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
                                  {group.totalSeats > 0
                                    ? `Seats Used (${Math.round((group.usedSeats / group.totalSeats) * 100)}%)`
                                    : 'No active capacity'}
                                </span>
                              </div>
                              {group.usedSeats > 0 ? (
                                <div style={{ display: 'flex', alignItems: 'center', gap: '0.3rem', flexWrap: 'wrap' }}>
                                  {group.macCount > 0 && (
                                    <span style={{
                                      fontSize: '0.69rem',
                                      padding: '0.1rem 0.35rem',
                                      borderRadius: '3px',
                                      background: 'rgba(2, 132, 199, 0.108)',
                                      color: '#0284c7',
                                      border: '1px solid rgba(2, 132, 199, 0.25)',
                                      display: 'inline-flex',
                                      alignItems: 'center',
                                      gap: '0.2rem'
                                    }}>
                                      <Laptop size={10} /> {group.macCount} Mac
                                    </span>
                                  )}
                                  {group.winCount > 0 && (
                                    <span style={{
                                      fontSize: '0.69rem',
                                      padding: '0.1rem 0.35rem',
                                      borderRadius: '3px',
                                      background: 'rgba(124, 58, 237, 0.108)',
                                      color: '#7c3aed', fontWeight: 600,
                                      border: '1px solid rgba(124, 58, 237, 0.25)',
                                      display: 'inline-flex',
                                      alignItems: 'center',
                                      gap: '0.2rem'
                                    }}>
                                      <Monitor size={10} /> {group.winCount} Windows
                                    </span>
                                  )}
                                  {group.linuxCount > 0 && (
                                    <span style={{
                                      fontSize: '0.69rem',
                                      padding: '0.1rem 0.35rem',
                                      borderRadius: '3px',
                                      background: 'rgba(5, 150, 105, 0.108)',
                                      color: '#059669',
                                      border: '1px solid rgba(5, 150, 105, 0.25)',
                                      display: 'inline-flex',
                                      alignItems: 'center',
                                      gap: '0.2rem'
                                    }}>
                                      <Server size={10} /> {group.linuxCount} Linux
                                    </span>
                                  )}
                                </div>
                              ) : (
                                <span style={{ fontSize: '0.72rem', color: 'var(--text-muted)' }}>
                                  0 enrolled endpoints
                                </span>
                              )}
                            </div>
                          </td>
                          <td style={{ padding: '0.75rem' }}>
                            {group.overallStatus === 'active' ? (
                              <span style={{ fontSize: '0.75rem', padding: '0.2rem 0.5rem', borderRadius: '4px', background: 'rgba(5, 150, 105, 0.135)', color: '#059669', border: '1px solid rgba(5, 150, 105, 0.3)', fontWeight: 500 }}>
                                Active
                              </span>
                            ) : group.overallStatus === 'expired' ? (
                              <span style={{ fontSize: '0.75rem', padding: '0.2rem 0.5rem', borderRadius: '4px', background: 'rgba(217, 119, 6, 0.135)', color: '#b45309', border: '1px solid rgba(217, 119, 6, 0.3)', fontWeight: 600 }}>
                                Expired
                              </span>
                            ) : (
                              <span style={{ fontSize: '0.75rem', padding: '0.2rem 0.5rem', borderRadius: '4px', background: 'rgba(220, 38, 38, 0.135)', color: '#dc2626', border: '1px solid rgba(220, 38, 38, 0.3)', fontWeight: 500 }}>
                                Revoked
                              </span>
                            )}
                          </td>
                          <td style={{ padding: '0.75rem', textAlign: 'center' }} onClick={(e) => e.stopPropagation()}>
                            <button
                              onClick={(e) => {
                                e.stopPropagation();
                                if (tmBusy) return;
                                if (!tmEnabled && !tmEligible) {
                                  alert('Threat & Risk Graph (Risk Assurance) is Enterprise-only. Activate an Enterprise/Corporate/Partner license for this tenant first, then enable it here.');
                                  return;
                                }
                                handleToggleThreatModel(group.tenantName, !tmEnabled);
                              }}
                              disabled={tmBusy}
                              title={
                                tmEnabled
                                  ? 'Threat & Risk Graph is ENABLED for this tenant — click to disable'
                                  : tmEligible
                                    ? 'Click to enable the Threat & Risk Graph (Risk Assurance) for this tenant'
                                    : 'Enterprise-only: activate an Enterprise/Corporate/Partner license for this tenant first'
                              }
                              style={{
                                background: tmEnabled ? 'rgba(5, 150, 105, 0.135)' : 'rgba(15, 23, 42, 0.03)',
                                border: tmEnabled ? '1px solid rgba(5, 150, 105, 0.4)' : '1px solid var(--border-normal)',
                                color: tmEnabled ? '#059669' : (tmEligible ? 'var(--text-secondary)' : 'var(--text-muted)'),
                                borderRadius: '999px',
                                padding: '0.25rem 0.6rem',
                                fontSize: '0.72rem',
                                fontWeight: 600,
                                cursor: tmBusy ? 'wait' : 'pointer',
                                display: 'inline-flex',
                                alignItems: 'center',
                                gap: '0.35rem',
                                opacity: (!tmEnabled && !tmEligible) ? 0.6 : 1
                              }}
                            >
                              <span style={{
                                width: '7px', height: '7px', borderRadius: '50%',
                                background: tmEnabled ? '#059669' : 'var(--text-muted)'
                              }} />
                              {tmBusy ? '…' : tmEnabled ? 'Enabled' : 'Disabled'}
                            </button>
                          </td>
                          <td style={{ padding: '0.75rem', textAlign: 'center' }} onClick={(e) => e.stopPropagation()}>
                            <div style={{ display: 'inline-flex', flexDirection: 'column', alignItems: 'center', gap: '0.3rem' }}>
                              <button
                                onClick={(e) => {
                                  e.stopPropagation();
                                  if (qsgBusy) return;
                                  handleToggleQsg(group.tenantName, !qsgEnabled);
                                }}
                                disabled={qsgBusy}
                                title={
                                  qsgEnabled
                                    ? 'QSG posture read access is ENABLED for this tenant — click to disable'
                                    : 'Click to enable external control-plane (QSG) read access for this tenant'
                                }
                                style={{
                                  background: qsgEnabled ? 'rgba(5, 150, 105, 0.135)' : 'rgba(15, 23, 42, 0.03)',
                                  border: qsgEnabled ? '1px solid rgba(5, 150, 105, 0.4)' : '1px solid var(--border-normal)',
                                  color: qsgEnabled ? '#059669' : 'var(--text-secondary)',
                                  borderRadius: '999px',
                                  padding: '0.25rem 0.6rem',
                                  fontSize: '0.72rem',
                                  fontWeight: 600,
                                  cursor: qsgBusy ? 'wait' : 'pointer',
                                  display: 'inline-flex',
                                  alignItems: 'center',
                                  gap: '0.35rem'
                                }}
                              >
                                <span style={{
                                  width: '7px', height: '7px', borderRadius: '50%',
                                  background: qsgEnabled ? '#059669' : 'var(--text-muted)'
                                }} />
                                {qsgBusy ? '…' : qsgEnabled ? 'Enabled' : 'Disabled'}
                              </button>
                              {qsgEnabled && (
                                <button
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    if (qsgGenBusy) return;
                                    handleGenerateQsgToken(group.tenantName);
                                  }}
                                  disabled={qsgGenBusy}
                                  title="Generate a read-only posture token for QSG (shown once)"
                                  style={{
                                    background: 'rgba(2, 132, 199, 0.09)',
                                    border: '1px solid rgba(2, 132, 199, 0.3)',
                                    color: '#0284c7',
                                    borderRadius: '4px',
                                    padding: '0.15rem 0.5rem',
                                    fontSize: '0.68rem',
                                    fontWeight: 600,
                                    cursor: qsgGenBusy ? 'wait' : 'pointer',
                                    whiteSpace: 'nowrap'
                                  }}
                                >
                                  {qsgGenBusy ? 'Generating…' : 'Generate token'}
                                </button>
                              )}
                            </div>
                          </td>
                          <td style={{ padding: '0.75rem', textAlign: 'center' }} onClick={(e) => e.stopPropagation()}>
                            {orgClient ? (
                              <ClmLicenseToggle
                                tenantName={orgClient.name}
                                license={clmLicenses[orgClient.name.toLowerCase()]}
                                onChanged={(l) => setClmLicenses(prev => ({ ...prev, [l.tenant.toLowerCase()]: l }))}
                                onNeedDetails={() => openClmDialog(orgClient.name)}
                              />
                            ) : (
                              <span title="This license group has no client record" style={{ color: 'var(--text-muted)', fontSize: '0.72rem' }}>No client record</span>
                            )}
                          </td>
                          <td style={{ padding: '0.75rem', textAlign: 'right' }}>
                            <div style={{ display: 'inline-flex', flexDirection: 'column', alignItems: 'flex-end', gap: '0.35rem' }}>
                            <button
                              onClick={(e) => {
                                e.stopPropagation();
                                toggleLicenseOrg(group.orgKey);
                              }}
                              style={{
                                background: isExpanded ? 'rgba(2, 132, 199, 0.135)' : 'rgba(15, 23, 42, 0.03)',
                                border: isExpanded ? '1px solid rgba(2, 132, 199, 0.4)' : '1px solid var(--border-normal)',
                                color: isExpanded ? '#0284c7' : 'var(--text-secondary)',
                                borderRadius: '4px',
                                padding: '0.3rem 0.65rem',
                                fontSize: '0.75rem',
                                cursor: 'pointer',
                                display: 'inline-flex',
                                alignItems: 'center',
                                gap: '0.35rem',
                                fontWeight: 500
                              }}
                            >
                              {isExpanded ? (
                                <>
                                  <ChevronUp size={12} />
                                  <span>Collapse</span>
                                </>
                              ) : (
                                <>
                                  <ChevronDown size={12} />
                                  <span>Expand ({group.subLicenses.length})</span>
                                </>
                              )}
                            </button>
                            {orgClient && (
                              <ClmLicenseDetailsButton
                                license={clmLicenses[orgClient.name.toLowerCase()]}
                                onOpen={() => openClmDialog(orgClient.name)}
                              />
                            )}
                            </div>
                          </td>
                        </tr>

                        {/* Collapsible Sub-Licenses Child View */}
                        {isExpanded && (
                          <tr style={{ background: 'rgba(15, 23, 42, 0.024)', borderBottom: '1px solid var(--border-normal)' }}>
                            <td colSpan={12} style={{ padding: '0.5rem 1.25rem 1.25rem 2.5rem' }}>
                              <div style={{
                                background: 'transparent',
                                border: '1px solid #e2e8f0',
                                borderRadius: '8px',
                                padding: '1rem',
                                boxShadow: 'inset 0 2px 6px rgba(15, 23, 42, 0.12)'
                              }}>
                                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.75rem', flexWrap: 'wrap', gap: '0.5rem' }}>
                                  <div style={{ fontSize: '0.8rem', fontWeight: 600, color: '#0284c7', display: 'flex', gap: '0.45rem', alignItems: 'center', letterSpacing: '0.3px' }}>
                                    <Key size={13} />
                                    <span>SUB-LICENSES & FLEET ENDPOINT KEYS ({group.subLicenses.length})</span>
                                  </div>
                                  <span style={{ fontSize: '0.76rem', color: 'var(--text-muted)' }}>
                                    Individual keys dispatched to client workstations, servers, or tenant departments.
                                  </span>
                                </div>

                                <div style={{ overflowX: 'auto' }}>
                                  <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '0.82rem' }}>
                                    <thead>
                                      <tr style={{ borderBottom: '1px solid #e2e8f0', textAlign: 'left', color: 'var(--text-muted)', fontSize: '0.74rem', textTransform: 'uppercase' }}>
                                        <th style={{ padding: '0.5rem' }}>#</th>
                                        <th style={{ padding: '0.5rem' }}>License Key</th>
                                        <th style={{ padding: '0.5rem' }}>Assigned Contact</th>
                                        <th style={{ padding: '0.5rem' }}>Seat Allocation</th>
                                        <th style={{ padding: '0.5rem' }}>Expiration</th>
                                        <th style={{ padding: '0.5rem' }}>Status</th>
                                        <th style={{ padding: '0.5rem', textAlign: 'right' }}>Actions</th>
                                      </tr>
                                    </thead>
                                    <tbody>
                                      {group.subLicenses.map((lic, idx) => {
                                        const isExpired = new Date(lic.expiresAt).getTime() < Date.now();
                                        const isRevoked = lic.status === 'revoked';
                                        const daysLeft = Math.max(0, Math.ceil((new Date(lic.expiresAt).getTime() - Date.now()) / 86400000));

                                        return (
                                          <tr key={lic.id || lic.licenseKey} style={{ borderBottom: '1px solid #e2e8f0', opacity: (isExpired || isRevoked) ? 0.6 : 1 }}>
                                            <td style={{ padding: '0.6rem 0.5rem', color: 'var(--text-muted)', fontFamily: 'monospace', fontSize: '0.76rem' }}>
                                              #{idx + 1}
                                            </td>
                                            <td style={{ padding: '0.6rem 0.5rem' }}>
                                              <div style={{ display: 'inline-flex', alignItems: 'center', gap: '0.45rem' }}>
                                                <code style={{
                                                  fontSize: '0.78rem',
                                                  background: 'rgba(15, 23, 42, 0.036)',
                                                  padding: '0.2rem 0.45rem',
                                                  borderRadius: '4px',
                                                  color: 'var(--accent-cyan)',
                                                  fontFamily: 'monospace'
                                                }}>
                                                  {lic.licenseKey}
                                                </code>
                                                <button
                                                  onClick={(e) => {
                                                    e.stopPropagation();
                                                    handleCopyKey(lic.licenseKey);
                                                  }}
                                                  title="Copy license key"
                                                  style={{
                                                    background: 'none',
                                                    border: 'none',
                                                    cursor: 'pointer',
                                                    color: copiedKey === lic.licenseKey ? 'var(--status-secure)' : 'var(--text-muted)',
                                                    padding: '2px'
                                                  }}
                                                >
                                                  {copiedKey === lic.licenseKey ? <Check size={13} /> : <Copy size={13} />}
                                                </button>
                                              </div>
                                            </td>
                                            <td style={{ padding: '0.6rem 0.5rem', color: 'var(--text-secondary)' }}>
                                              {lic.contactEmail ? (
                                                <div>
                                                  <div style={{ color: 'var(--text-primary)', fontWeight: 500 }}>{lic.contactName || 'Primary Admin'}</div>
                                                  <div style={{ color: '#0284c7', fontSize: '0.72rem' }}>{lic.contactEmail}</div>
                                                </div>
                                              ) : (
                                                <span style={{ color: 'var(--text-dim)', fontStyle: 'italic' }}>Shared tenant admin</span>
                                              )}
                                            </td>
                                            <td style={{ padding: '0.6rem 0.5rem', color: 'var(--text-primary)', fontWeight: 500 }}>
                                              {(() => {
                                                const licMachines = { length: group.seatsByKey[(lic.licenseKey || '').trim().toUpperCase()] || 0 };
                                                return (
                                                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                                                    <span style={{ fontWeight: 600, color: licMachines.length > 0 ? '#0284c7' : 'var(--text-primary)' }}>
                                                      {licMachines.length} / {lic.seats ? `${lic.seats.toLocaleString()} Seats` : 'N/A'}
                                                    </span>
                                                    {licMachines.length > 0 ? (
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
                                                    ) : (
                                                      <span style={{
                                                        fontSize: '0.7rem',
                                                        color: 'var(--text-muted)',
                                                        background: 'rgba(15, 23, 42, 0.024)',
                                                        padding: '0.1rem 0.35rem',
                                                        borderRadius: '3px'
                                                      }}>
                                                        Available
                                                      </span>
                                                    )}
                                                  </div>
                                                );
                                              })()}
                                            </td>
                                            <td style={{ padding: '0.6rem 0.5rem', color: 'var(--text-secondary)' }}>
                                              <div>{lic.expiresAt ? new Date(lic.expiresAt).toLocaleDateString() : 'N/A'}</div>
                                              {!isExpired && !isRevoked && (
                                                <div style={{ fontSize: '0.72rem', color: daysLeft < 7 ? 'var(--status-warning)' : 'var(--text-muted)' }}>
                                                  {daysLeft} days remaining
                                                </div>
                                              )}
                                            </td>
                                            <td style={{ padding: '0.6rem 0.5rem' }}>
                                              {isRevoked ? (
                                                <span style={{ fontSize: '0.72rem', padding: '0.15rem 0.4rem', borderRadius: '4px', background: 'rgba(220, 38, 38, 0.135)', color: '#dc2626', border: '1px solid rgba(220, 38, 38, 0.3)' }}>
                                                  Revoked
                                                </span>
                                              ) : isExpired ? (
                                                <span style={{ fontSize: '0.72rem', padding: '0.15rem 0.4rem', borderRadius: '4px', background: 'rgba(217, 119, 6, 0.135)', color: '#b45309', fontWeight: 600, border: '1px solid rgba(217, 119, 6, 0.3)' }}>
                                                  Expired
                                                </span>
                                              ) : (
                                                <span style={{ fontSize: '0.72rem', padding: '0.15rem 0.4rem', borderRadius: '4px', background: 'rgba(5, 150, 105, 0.135)', color: '#059669', border: '1px solid rgba(5, 150, 105, 0.3)' }}>
                                                  Active
                                                </span>
                                              )}
                                            </td>
                                            <td style={{ padding: '0.6rem 0.5rem', textAlign: 'right' }}>
                                              <div style={{ display: 'inline-flex', gap: '0.4rem', alignItems: 'center', justifyContent: 'flex-end' }}>
                                                {!isRevoked && (
                                                  <button
                                                    onClick={(e) => {
                                                      e.stopPropagation();
                                                      handleSendLicenseEmail(lic);
                                                    }}
                                                    disabled={emailSendingKey === lic.licenseKey}
                                                    title={`Send key to ${lic.contactEmail || 'contact'} from License@Quarkshield.ai`}
                                                    style={{
                                                      background: 'rgba(2, 132, 199, 0.09)',
                                                      border: '1px solid rgba(2, 132, 199, 0.35)',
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
                                                    <Mail size={11} />
                                                    {emailSendingKey === lic.licenseKey ? 'Sending...' : 'Email Key'}
                                                  </button>
                                                )}
                                                {!isRevoked && (
                                                  <button
                                                    onClick={(e) => {
                                                      e.stopPropagation();
                                                      handleRevokeLicense(lic.id, lic.licenseKey);
                                                    }}
                                                    disabled={revokingId === lic.id}
                                                    title="Revoke License"
                                                    style={{
                                                      background: 'none',
                                                      border: '1px solid rgba(220, 38, 38, 0.3)',
                                                      color: '#dc2626',
                                                      borderRadius: '4px',
                                                      padding: '0.25rem 0.55rem',
                                                      fontSize: '0.72rem',
                                                      cursor: 'pointer'
                                                    }}
                                                  >
                                                    {revokingId === lic.id ? 'Revoking...' : 'Revoke'}
                                                  </button>
                                                )}
                                                {isRevoked && (
                                                  <button
                                                    onClick={(e) => {
                                                      e.stopPropagation();
                                                      handleReactivateLicense(lic.id, lic.licenseKey);
                                                    }}
                                                    disabled={reactivatingId === lic.id}
                                                    title="Reactivate (un-revoke) this license and notify the tenant admin"
                                                    style={{
                                                      background: 'rgba(5, 150, 105, 0.108)',
                                                      border: '1px solid rgba(5, 150, 105, 0.4)',
                                                      color: '#059669',
                                                      borderRadius: '4px',
                                                      padding: '0.25rem 0.55rem',
                                                      fontSize: '0.72rem',
                                                      cursor: 'pointer',
                                                      display: 'inline-flex',
                                                      alignItems: 'center',
                                                      gap: '0.25rem'
                                                    }}
                                                  >
                                                    <RefreshCw size={11} />
                                                    {reactivatingId === lic.id ? 'Reactivating...' : 'Reactivate'}
                                                  </button>
                                                )}
                                              </div>
                                            </td>
                                          </tr>
                                        );
                                      })}
                                    </tbody>
                                  </table>
                                </div>
                              </div>

                              {/* Enrolled Workstations Consuming Seats Card */}
                              <div style={{
                                marginTop: '1rem',
                                background: 'transparent',
                                border: '1px solid #e2e8f0',
                                borderRadius: '8px',
                                padding: '1rem',
                                boxShadow: 'inset 0 2px 6px rgba(15, 23, 42, 0.12)'
                              }}>
                                {(() => {
                                  const isWorkstationsCollapsed = !!collapsedWorkstations[group.orgKey];
                                  return (
                                    <>
                                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: isWorkstationsCollapsed ? 0 : '0.75rem', flexWrap: 'wrap', gap: '0.5rem' }}>
                                        <div 
                                          onClick={() => toggleWorkstationsCollapse(group.orgKey)}
                                          style={{ fontSize: '0.8rem', fontWeight: 600, color: '#0284c7', display: 'flex', gap: '0.45rem', alignItems: 'center', letterSpacing: '0.3px', cursor: 'pointer' }}
                                        >
                                          <ChevronRight
                                            size={14}
                                            style={{
                                              transform: isWorkstationsCollapsed ? 'rotate(0deg)' : 'rotate(90deg)',
                                              transition: 'transform 0.2s ease',
                                              color: '#0284c7'
                                            }}
                                          />
                                          <Laptop size={14} />
                                          <span>ENROLLED WORKSTATIONS CONSUMING SEATS ({group.usedSeats} Active Device{group.usedSeats !== 1 ? 's' : ''})</span>
                                        </div>
                                        <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', flexWrap: 'wrap' }}>
                                          <div style={{ fontSize: '0.76rem', color: 'var(--text-muted)', display: 'flex', alignItems: 'center', gap: '0.65rem' }}>
                                            <span>Seat Utilization: <strong style={{ color: group.usedSeats > 0 ? '#0284c7' : 'var(--text-secondary)' }}>{group.usedSeats} / {group.totalSeats > 0 ? group.totalSeats : '—'} {group.totalSeats > 0 ? `(${Math.round((group.usedSeats / group.totalSeats) * 100)}%)` : '(no active capacity)'}</strong></span>
                                            {group.macCount > 0 && <span style={{ color: '#0284c7' }}>• {group.macCount} macOS</span>}
                                            {group.winCount > 0 && <span style={{ color: '#7c3aed', fontWeight: 600 }}>• {group.winCount} Windows</span>}
                                            {group.linuxCount > 0 && <span style={{ color: '#059669' }}>• {group.linuxCount} Linux</span>}
                                          </div>
                                          <button
                                            onClick={() => toggleWorkstationsCollapse(group.orgKey)}
                                            style={{
                                              background: 'rgba(15, 23, 42, 0.024)',
                                              border: '1px solid #e2e8f0',
                                              borderRadius: '4px',
                                              color: 'var(--text-secondary)',
                                              padding: '0.2rem 0.5rem',
                                              fontSize: '0.72rem',
                                              cursor: 'pointer',
                                              display: 'inline-flex',
                                              alignItems: 'center',
                                              gap: '0.25rem'
                                            }}
                                          >
                                            {isWorkstationsCollapsed ? <ChevronDown size={12} /> : <ChevronUp size={12} />}
                                            {isWorkstationsCollapsed ? 'Expand Devices' : 'Collapse Devices'}
                                          </button>
                                        </div>
                                      </div>

                                      {!isWorkstationsCollapsed && (
                                        group.machines.length > 0 ? (
                                          <div style={{ overflowX: 'auto' }}>
                                            <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '0.82rem' }}>
                                              <thead>
                                                <tr style={{ borderBottom: '1px solid #e2e8f0', textAlign: 'left', color: 'var(--text-muted)', fontSize: '0.74rem', textTransform: 'uppercase' }}>
                                                  <th style={{ padding: '0.5rem' }}>Device Hostname</th>
                                                  <th style={{ padding: '0.5rem' }}>Platform / OS</th>
                                                  <th style={{ padding: '0.5rem' }}>IP Address</th>
                                                  <th style={{ padding: '0.5rem' }}>Active License Key</th>
                                                  <th style={{ padding: '0.5rem' }}>PQC Risk Score</th>
                                                  <th style={{ padding: '0.5rem' }}>Agent Status</th>
                                                  <th style={{ padding: '0.5rem', textAlign: 'right' }}>Last Seen</th>
                                                </tr>
                                              </thead>
                                              <tbody>
                                                {group.machines.map(m => {
                                                  const isMac = (m.os || '').toLowerCase().includes('darwin') || (m.os || '').toLowerCase().includes('mac');
                                                  const isWin = (m.os || '').toLowerCase().includes('win');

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
                                                          <span style={{ fontWeight: 600, color: 'var(--text-primary)', fontFamily: 'monospace' }}>
                                                            {m.hostname}
                                                          </span>
                                                        </div>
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
                                                      <td style={{ padding: '0.6rem 0.5rem', color: 'var(--text-secondary)', fontFamily: 'monospace', fontSize: '0.78rem' }}>
                                                        {m.ip || '127.0.0.1'}
                                                      </td>
                                                      <td style={{ padding: '0.6rem 0.5rem' }}>
                                                        <code style={{
                                                          fontSize: '0.74rem',
                                                          background: 'rgba(15, 23, 42, 0.032)',
                                                          padding: '0.15rem 0.4rem',
                                                          borderRadius: '3px',
                                                          color: 'var(--accent-cyan)',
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
                                                          background: (m.quantumRiskScore || 0) >= 80 ? 'rgba(220, 38, 38, 0.16)' : (m.quantumRiskScore || 0) >= 50 ? 'rgba(217, 119, 6, 0.16)' : 'rgba(34, 197, 94, 0.2)',
                                                          color: (m.quantumRiskScore || 0) >= 80 ? '#dc2626' : (m.quantumRiskScore || 0) >= 50 ? '#b45309' : '#059669',
                                                          border: (m.quantumRiskScore || 0) >= 80 ? '1px solid rgba(220, 38, 38, 0.35)' : (m.quantumRiskScore || 0) >= 50 ? '1px solid rgba(245, 158, 11, 0.35)' : '1px solid rgba(34, 197, 94, 0.35)'
                                                        }}>
                                                          {m.quantumRiskScore || 0}/100 ({m.riskLevel ? m.riskLevel.toUpperCase() : 'SECURE'})
                                                        </span>
                                                      </td>
                                                      <td style={{ padding: '0.6rem 0.5rem' }}>
                                                        <span style={{
                                                          fontSize: '0.72rem',
                                                          padding: '0.15rem 0.4rem',
                                                          borderRadius: '4px',
                                                          background: m.status === 'online' ? 'rgba(5, 150, 105, 0.135)' : 'rgba(15, 23, 42, 0.036)',
                                                          color: m.status === 'online' ? '#059669' : 'var(--text-muted)',
                                                          border: m.status === 'online' ? '1px solid rgba(5, 150, 105, 0.3)' : '1px solid #e2e8f0',
                                                          display: 'inline-flex',
                                                          alignItems: 'center',
                                                          gap: '0.3rem'
                                                        }}>
                                                          <span style={{
                                                            width: '6px',
                                                            height: '6px',
                                                            borderRadius: '50%',
                                                            background: m.status === 'online' ? '#059669' : 'var(--text-muted)',
                                                            boxShadow: m.status === 'online' ? '0 0 6px rgba(5, 150, 105, 0.12)' : 'none'
                                                          }} />
                                                          {m.status === 'online' ? 'Online' : 'Offline'}
                                                        </span>
                                                      </td>
                                                      <td style={{ padding: '0.6rem 0.5rem', textAlign: 'right', color: 'var(--text-muted)', fontSize: '0.74rem' }}>
                                                        {m.lastSeen ? new Date(m.lastSeen).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' }) : 'Recently'}
                                                      </td>
                                                    </tr>
                                                  );
                                                })}
                                              </tbody>
                                            </table>
                                          </div>
                                        ) : (
                                          <div style={{
                                            padding: '1.25rem',
                                            textAlign: 'center',
                                            color: 'var(--text-muted)',
                                            background: 'transparent',
                                            borderRadius: '6px',
                                            border: '1px dashed #e2e8f0',
                                            fontSize: '0.8rem'
                                          }}>
                                            {group.usedSeats > 0
                                              ? `${group.usedSeats} endpoint${group.usedSeats !== 1 ? 's' : ''} enrolled for ${group.tenantName}. Hostnames, IPs and per-device detail are tenant data — visible only through the Support Mirror while the tenant has granted support access.`
                                              : `No endpoint machines currently enrolled for ${group.tenantName}.`}
                                          </div>
                                        )
                                      )}
                                    </>
                                  );
                                })()}
                              </div>
                            </td>
                          </tr>
                        )}
                      </React.Fragment>
                    );
                  })}

                  {filteredLicenseGroups.length === 0 && (
                    <tr>
                      <td colSpan={11} style={{ textAlign: 'center', padding: '2.5rem', color: 'var(--text-muted)' }}>
                        {licenseFilter ? 'No organizations or sub-licenses matching your search.' : 'No partner or corporate licenses issued yet. Use the form above to issue a new license key.'}
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* Super Admin Platform Operators & Control Plane User Registry */}
      {activeSubTab === 'users' && (
        <div style={{ marginTop: '1.5rem', display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
          {/* Toast Notification */}
          {opToast && (
            <div style={{
              position: 'fixed',
              top: '24px',
              right: '24px',
              background: 'linear-gradient(135deg, #059669 0%, #059669 100%)',
              color: '#ffffff',
              padding: '0.75rem 1.25rem',
              borderRadius: '8px',
              boxShadow: '0 10px 25px rgba(15, 23, 42, 0.12)',
              display: 'flex',
              alignItems: 'center',
              gap: '0.6rem',
              zIndex: 10000,
              fontSize: '0.85rem',
              fontWeight: 600
            }}>
              <CheckCircle2 size={16} />
              <span>{opToast}</span>
            </div>
          )}

          {/* Architectural Privilege Notice */}
          <div className="glass-panel" style={{
            padding: '1.15rem 1.5rem',
            background: 'linear-gradient(135deg, rgba(2, 132, 199, 0.072) 0%, #ffffff 100%)',
            border: '1px solid rgba(2, 132, 199, 0.25)',
            borderRadius: '12px',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: '1rem',
            flexWrap: 'wrap'
          }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.85rem' }}>
              <div style={{
                width: '42px',
                height: '42px',
                borderRadius: '10px',
                background: 'rgba(2, 132, 199, 0.135)',
                border: '1px solid rgba(2, 132, 199, 0.35)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                flexShrink: 0
              }}>
                <ShieldCheck size={22} color="#0284c7" />
              </div>
              <div>
                <h4 style={{ margin: 0, fontSize: '0.98rem', color: '#0f172a', fontWeight: 700, display: 'flex', alignItems: 'center', gap: '0.45rem' }}>
                  Platform Operators & Central Control Plane Directory
                  <span style={{ fontSize: '0.68rem', padding: '0.1rem 0.4rem', borderRadius: '4px', background: 'rgba(2, 132, 199, 0.16)', color: '#0284c7', fontWeight: 700, border: '1px solid rgba(2, 132, 199, 0.35)' }}>
                    SUPER ADMIN ACCESS ONLY
                  </span>
                </h4>
                <p style={{ margin: '0.2rem 0 0 0', fontSize: '0.82rem', color: 'var(--text-secondary)' }}>
                  This registry strictly governs internal QuarkShield platform operators, SecOps leads, and Tier-3 support engineers with root control plane privileges. 
                  <strong style={{ color: '#0f172a' }}> Tenant end-users are self-managed</strong> by customers independently inside their private tenant workspaces under the <em>Team & 2FA Policies</em> tab.
                </p>
              </div>
            </div>

            {onMirrorTenant && (
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                <button
                  type="button"
                  onClick={() => setActiveSubTab('registry')}
                  style={{
                    padding: '0.45rem 0.85rem',
                    fontSize: '0.8rem',
                    background: 'rgba(234, 179, 8, 0.12)',
                    color: '#facc15',
                    border: '1px solid rgba(234, 179, 8, 0.35)',
                    borderRadius: '6px',
                    cursor: 'pointer',
                    display: 'flex',
                    alignItems: 'center',
                    gap: '0.4rem',
                    fontWeight: 600
                  }}
                >
                  <Eye size={13} /> Open Tenant Support Mirror
                </button>
              </div>
            )}
          </div>

          {/* Security Metrics Grid */}
          <div className="metrics-grid" style={{ gridTemplateColumns: 'repeat(4, 1fr)', gap: '1rem' }}>
            <div className="glass-panel metric-card">
              <div className="metric-info">
                <h3>ACTIVE PLATFORM OPERATORS</h3>
                <div className="metric-value" style={{ color: 'var(--accent-cyan)' }}>{operators.length}</div>
                <div className="metric-trend" style={{ color: 'var(--text-secondary)' }}>
                  {operators.filter(o => o.role === 'root_admin').length} Root • {operators.filter(o => o.role === 'secops_lead').length} SecOps • {operators.filter(o => o.role === 'support_engineer').length} Support
                </div>
              </div>
              <div className="metric-icon" style={{ color: 'var(--accent-cyan)' }}>
                <Users size={24} />
              </div>
            </div>

            <div className="glass-panel metric-card">
              <div className="metric-info">
                <h3>2FA / MFA ENFORCEMENT</h3>
                <div className="metric-value" style={{ color: '#059669' }}>100%</div>
                <div className="metric-trend" style={{ color: 'var(--text-secondary)' }}>
                  Hardware FIDO2 & TOTP Enforced
                </div>
              </div>
              <div className="metric-icon" style={{ color: '#059669' }}>
                <Lock size={24} />
              </div>
            </div>

            <div className="glass-panel metric-card">
              <div className="metric-info">
                <h3>PQC HANDSHAKE AUDIT</h3>
                <div className="metric-value" style={{ color: '#0284c7' }}>FIPS 203</div>
                <div className="metric-trend" style={{ color: 'var(--text-secondary)' }}>
                  ML-KEM-768 Hybrid Protocol Active
                </div>
              </div>
              <div className="metric-icon" style={{ color: '#0284c7' }}>
                <Activity size={24} />
              </div>
            </div>

            <div className="glass-panel metric-card">
              <div className="metric-info">
                <h3>SUPPORT MIRROR AUTHORITY</h3>
                <div className="metric-value" style={{ color: '#facc15' }}>TIER-3+</div>
                <div className="metric-trend" style={{ color: 'var(--text-secondary)' }}>
                  Live Diagnostics Impersonation
                </div>
              </div>
              <div className="metric-icon" style={{ color: '#facc15' }}>
                <Eye size={24} />
              </div>
            </div>
          </div>

          {/* Search, Filters, and Add Operator Bar */}
          <div className="glass-panel" style={{ padding: '1.25rem', display: 'flex', flexDirection: 'column', gap: '1rem' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '1rem' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', flex: 1, minWidth: '300px' }}>
                <div style={{ position: 'relative', flex: 1, maxWidth: '380px' }}>
                  <Search size={14} style={{ position: 'absolute', left: '0.75rem', top: '50%', transform: 'translateY(-50%)', color: 'var(--text-muted)' }} />
                  <input
                    type="text"
                    placeholder="Search operators by name, email, or role..."
                    value={operatorSearch}
                    onChange={(e) => setOperatorSearch(e.target.value)}
                    style={{
                      width: '100%',
                      background: 'rgba(15, 23, 42, 0.024)',
                      border: '1px solid var(--border-normal)',
                      borderRadius: '6px',
                      padding: '0.5rem 0.75rem 0.5rem 2.2rem',
                      color: 'var(--text-primary)',
                      fontSize: '0.85rem',
                      outline: 'none'
                    }}
                  />
                </div>

                <select
                  value={operatorRoleFilter}
                  onChange={(e) => setOperatorRoleFilter(e.target.value as any)}
                  style={{
                    background: 'rgba(15, 23, 42, 0.024)',
                    color: 'var(--text-primary)',
                    border: '1px solid var(--border-normal)',
                    borderRadius: '6px',
                    padding: '0.5rem 0.75rem',
                    fontSize: '0.85rem',
                    outline: 'none'
                  }}
                >
                  <option value="all">All Roles ({operators.length})</option>
                  <option value="root_admin">Root Master Admins</option>
                  <option value="secops_lead">Platform SecOps Leads</option>
                  <option value="support_engineer">Tier-3 Support Engineers</option>
                  <option value="compliance_auditor">SOC2 / FedRAMP Auditors</option>
                </select>
              </div>

              <button
                type="button"
                onClick={() => setShowAddOperatorModal(true)}
                style={{
                  background: 'linear-gradient(135deg, #0284c7 0%, #0284c7 100%)',
                  color: '#ffffff',
                  border: 'none',
                  borderRadius: '6px',
                  padding: '0.5rem 1.15rem',
                  fontSize: '0.85rem',
                  fontWeight: 700,
                  cursor: 'pointer',
                  display: 'flex',
                  alignItems: 'center',
                  gap: '0.45rem',
                  boxShadow: '0 4px 12px rgba(2, 132, 199, 0.35)',
                  transition: 'all 0.15s'
                }}
              >
                <Plus size={15} /> Invite Platform Operator
              </button>
            </div>

            {/* Operators Table */}
            <div style={{ overflowX: 'auto', border: '1px solid var(--border-normal)', borderRadius: '8px' }}>
              <table style={{ width: '100%', borderCollapse: 'collapse', textAlign: 'left', fontSize: '0.85rem' }}>
                <thead>
                  <tr style={{ background: 'transparent', borderBottom: '1px solid var(--border-normal)', color: 'var(--text-secondary)' }}>
                    <th style={{ padding: '0.75rem 1rem' }}>OPERATOR / IDENTITY</th>
                    <th style={{ padding: '0.75rem 1rem' }}>CONTROL PLANE ROLE & SCOPE</th>
                    <th style={{ padding: '0.75rem 1rem' }}>2FA / MFA SECURITY</th>
                    <th style={{ padding: '0.75rem 1rem' }}>LAST CONSOLE ACTIVITY</th>
                    <th style={{ padding: '0.75rem 1rem' }}>STATUS</th>
                    <th style={{ padding: '0.75rem 1rem', textAlign: 'center' }}>ACTIONS</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredOperators.map(op => {
                    const initials = op.name.split(' ').map(n => n[0]).join('').toUpperCase().slice(0, 2) || 'OP';
                    const isRoot = op.role === 'root_admin';
                    const isSecOps = op.role === 'secops_lead';
                    const isSupport = op.role === 'support_engineer';

                    const roleBadgeStyle = isRoot ? {
                      background: 'rgba(220, 38, 38, 0.135)',
                      color: '#dc2626',
                      border: '1px solid rgba(220, 38, 38, 0.4)'
                    } : isSecOps ? {
                      background: 'rgba(6, 182, 212, 0.15)',
                      color: '#0284c7',
                      border: '1px solid rgba(6, 182, 212, 0.4)'
                    } : isSupport ? {
                      background: 'rgba(217, 119, 6, 0.135)',
                      color: '#b45309',
                      border: '1px solid rgba(217, 119, 6, 0.4)'
                    } : {
                      background: 'rgba(5, 150, 105, 0.135)',
                      color: '#059669',
                      border: '1px solid rgba(5, 150, 105, 0.4)'
                    };

                    return (
                      <tr key={op.id} style={{ borderBottom: '1px solid var(--border-normal)', transition: 'background-color 0.15s' }}>
                        <td style={{ padding: '0.75rem 1rem' }}>
                          <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
                            <div style={{
                              width: '36px',
                              height: '36px',
                              borderRadius: '50%',
                              background: isRoot ? 'linear-gradient(135deg, #dc2626 0%, #b91c1c 100%)' : 'linear-gradient(135deg, #0284c7 0%, #0369a1 100%)',
                              color: '#0f172a',
                              display: 'flex',
                              alignItems: 'center',
                              justifyContent: 'center',
                              fontWeight: 700,
                              fontSize: '0.75rem',
                              flexShrink: 0
                            }}>
                              {initials}
                            </div>
                            <div>
                              <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                                <strong style={{ color: 'var(--text-primary)', fontSize: '0.88rem' }}>{op.name}</strong>
                                {op.isRootOwner && (
                                  <span style={{ fontSize: '0.65rem', padding: '0.1rem 0.35rem', borderRadius: '3px', background: 'rgba(220, 38, 38, 0.16)', color: '#dc2626', fontWeight: 700, border: '1px solid rgba(220, 38, 38, 0.4)' }}>
                                    PRIMARY ROOT
                                  </span>
                                )}
                              </div>
                              <div style={{ fontSize: '0.78rem', color: 'var(--accent-cyan)', fontFamily: 'var(--font-mono)' }}>
                                {op.email}
                              </div>
                            </div>
                          </div>
                        </td>

                        <td style={{ padding: '0.75rem 1rem' }}>
                          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.2rem' }}>
                            <span style={{
                              padding: '0.15rem 0.5rem',
                              borderRadius: '4px',
                              fontSize: '0.74rem',
                              fontWeight: 700,
                              display: 'inline-block',
                              width: 'fit-content',
                              ...roleBadgeStyle
                            }}>
                              {op.roleDisplayName}
                            </span>
                            <span style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
                              {op.accessScope}
                            </span>
                          </div>
                        </td>

                        <td style={{ padding: '0.75rem 1rem' }}>
                          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.2rem' }}>
                            <div style={{ display: 'flex', alignItems: 'center', gap: '0.35rem' }}>
                              <span style={{
                                display: 'inline-flex',
                                alignItems: 'center',
                                gap: '0.25rem',
                                fontSize: '0.72rem',
                                color: '#059669',
                                background: 'rgba(5, 150, 105, 0.135)',
                                padding: '0.1rem 0.4rem',
                                borderRadius: '4px',
                                fontWeight: 700
                              }}>
                                <Lock size={10} /> MFA ENFORCED
                              </span>
                            </div>
                            <span style={{ fontSize: '0.74rem', color: 'var(--text-muted)' }}>
                              {op.mfaType}
                            </span>
                          </div>
                        </td>

                        <td style={{ padding: '0.75rem 1rem' }}>
                          <div style={{ fontSize: '0.8rem', color: 'var(--text-primary)' }}>
                            {op.lastLogin.includes('T') ? new Date(op.lastLogin).toLocaleString() : op.lastLogin}
                          </div>
                          <div style={{ fontSize: '0.74rem', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>
                            IP: {op.lastIp}
                          </div>
                        </td>

                        <td style={{ padding: '0.75rem 1rem' }}>
                          {op.status === 'active' ? (
                            <span style={{
                              display: 'inline-flex',
                              alignItems: 'center',
                              gap: '0.3rem',
                              color: '#059669',
                              fontWeight: 700,
                              fontSize: '0.76rem',
                              background: 'rgba(5, 150, 105, 0.108)',
                              padding: '0.15rem 0.45rem',
                              borderRadius: '4px'
                            }}>
                              <span style={{ width: '6px', height: '6px', borderRadius: '50%', background: '#059669' }} />
                              ACTIVE
                            </span>
                          ) : (
                            <span style={{
                              display: 'inline-flex',
                              alignItems: 'center',
                              gap: '0.3rem',
                              color: '#b45309',
                              fontWeight: 700,
                              fontSize: '0.76rem',
                              background: 'rgba(217, 119, 6, 0.108)',
                              padding: '0.15rem 0.45rem',
                              borderRadius: '4px'
                            }}>
                              <span style={{ width: '6px', height: '6px', borderRadius: '50%', background: '#b45309' }} />
                              SUSPENDED
                            </span>
                          )}
                        </td>

                        <td style={{ padding: '0.75rem 1rem', textAlign: 'center' }}>
                          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', gap: '0.35rem', flexWrap: 'wrap' }}>
                            <select
                              value={op.role}
                              disabled={op.isRootOwner}
                              onChange={(e) => handleChangeOperatorRole(op.id, e.target.value as any)}
                              title={op.isRootOwner ? 'Primary Root role cannot be altered' : 'Modify Control Plane Role'}
                              style={{
                                background: 'rgba(15, 23, 42, 0.028)',
                                color: op.isRootOwner ? 'var(--text-muted)' : 'var(--text-primary)',
                                border: '1px solid var(--border-normal)',
                                borderRadius: '4px',
                                padding: '0.3rem 0.5rem',
                                fontSize: '0.75rem',
                                outline: 'none',
                                cursor: op.isRootOwner ? 'not-allowed' : 'pointer'
                              }}
                            >
                              <option value="root_admin">Root Master Admin</option>
                              <option value="secops_lead">SecOps Lead</option>
                              <option value="support_engineer">Tier-3 Support</option>
                              <option value="compliance_auditor">Compliance Auditor</option>
                            </select>

                            <button
                              type="button"
                              onClick={() => handleResetOperatorPassword(op)}
                              title={`Reset password and email temporary password to ${op.email}`}
                              style={{
                                background: 'rgba(2, 132, 199, 0.09)',
                                color: '#0284c7',
                                border: '1px solid rgba(2, 132, 199, 0.35)',
                                borderRadius: '4px',
                                padding: '0.3rem 0.55rem',
                                fontSize: '0.75rem',
                                cursor: 'pointer',
                                display: 'inline-flex',
                                alignItems: 'center',
                                gap: '0.3rem'
                              }}
                            >
                              <Key size={12} /> Reset Password
                            </button>

                            <button
                              type="button"
                              onClick={() => setOperatorToReset2FA(op)}
                              title={`Generate emergency 2FA reset token for ${op.email}`}
                              style={{
                                background: 'rgba(15, 23, 42, 0.03)',
                                color: 'var(--text-secondary)',
                                border: '1px solid var(--border-normal)',
                                borderRadius: '4px',
                                padding: '0.3rem 0.55rem',
                                fontSize: '0.75rem',
                                cursor: 'pointer',
                                display: 'inline-flex',
                                alignItems: 'center',
                                gap: '0.3rem'
                              }}
                            >
                              <Key size={12} /> Reset 2FA
                            </button>

                            <button
                              type="button"
                              disabled={op.isRootOwner}
                              onClick={() => handleToggleOperatorStatus(op.id)}
                              title={op.isRootOwner ? 'Primary Root cannot be suspended' : op.status === 'active' ? 'Suspend operator access' : 'Reactivate operator'}
                              style={{
                                background: op.status === 'active' ? 'rgba(217, 119, 6, 0.108)' : 'rgba(5, 150, 105, 0.108)',
                                color: op.status === 'active' ? '#b45309' : '#059669',
                                border: `1px solid ${op.status === 'active' ? 'rgba(217, 119, 6, 0.35)' : 'rgba(5, 150, 105, 0.35)'}`,
                                borderRadius: '4px',
                                padding: '0.3rem 0.55rem',
                                fontSize: '0.75rem',
                                cursor: op.isRootOwner ? 'not-allowed' : 'pointer',
                                opacity: op.isRootOwner ? 0.4 : 1,
                                display: 'inline-flex',
                                alignItems: 'center',
                                gap: '0.25rem'
                              }}
                            >
                              {op.status === 'active' ? <Lock size={12} /> : <Unlock size={12} />}
                              {op.status === 'active' ? 'Suspend' : 'Activate'}
                            </button>

                            <button
                              type="button"
                              disabled={op.isRootOwner}
                              onClick={() => setOperatorToDelete(op)}
                              title={op.isRootOwner ? 'Primary Root cannot be removed' : `Revoke & Remove ${op.email}`}
                              style={{
                                background: 'rgba(220, 38, 38, 0.108)',
                                color: '#dc2626',
                                border: '1px solid rgba(220, 38, 38, 0.35)',
                                borderRadius: '4px',
                                padding: '0.3rem 0.5rem',
                                fontSize: '0.75rem',
                                cursor: op.isRootOwner ? 'not-allowed' : 'pointer',
                                opacity: op.isRootOwner ? 0.4 : 1
                              }}
                            >
                              <Trash2 size={12} />
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  })}

                  {filteredOperators.length === 0 && (
                    <tr>
                      <td colSpan={6} style={{ textAlign: 'center', padding: '2.5rem', color: 'var(--text-muted)' }}>
                        No platform operators found matching "{operatorSearch}".
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* MODAL: Invite Platform Operator */}
      {showAddOperatorModal && (
        <div style={{
          position: 'fixed',
          top: 0,
          left: 0,
          right: 0,
          bottom: 0,
          backgroundColor: 'rgba(15, 23, 42, 0.06)',
          backdropFilter: 'blur(4px)',
          display: 'flex',
          justifyContent: 'center',
          alignItems: 'center',
          zIndex: 9999,
          padding: '1.5rem'
        }}>
          <div className="glass-panel" style={{
            maxWidth: '520px',
            width: '100%',
            padding: '1.75rem',
            background: 'var(--bg-card)',
            border: '1px solid rgba(2, 132, 199, 0.4)',
            borderRadius: '12px',
            boxShadow: '0 20px 40px rgba(15, 23, 42, 0.12)'
          }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1.25rem' }}>
              <h3 style={{ margin: 0, fontSize: '1.15rem', color: '#0f172a', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                <Users size={18} color="var(--accent-cyan)" /> Invite Platform Operator
              </h3>
              <button
                type="button"
                onClick={() => setShowAddOperatorModal(false)}
                style={{ background: 'none', border: 'none', color: 'var(--text-muted)', cursor: 'pointer' }}
              >
                <X size={18} />
              </button>
            </div>

            <form onSubmit={handleAddOperator} style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
              <div>
                <label style={{ display: 'block', fontSize: '0.82rem', color: 'var(--text-secondary)', marginBottom: '0.35rem', fontWeight: 600 }}>
                  Operator Full Name *
                </label>
                <input
                  type="text"
                  required
                  placeholder="e.g. Sridhar GS or Sarah Jenkins"
                  value={newOpName}
                  onChange={(e) => setNewOpName(e.target.value)}
                  style={{
                    width: '100%',
                    background: 'rgba(15, 23, 42, 0.03)',
                    border: '1px solid var(--border-normal)',
                    borderRadius: '6px',
                    padding: '0.55rem 0.85rem',
                    color: 'var(--text-primary)',
                    fontSize: '0.88rem',
                    outline: 'none'
                  }}
                />
              </div>

              <div>
                <label style={{ display: 'block', fontSize: '0.82rem', color: 'var(--text-secondary)', marginBottom: '0.35rem', fontWeight: 600 }}>
                  Corporate / Super Admin Email *
                </label>
                <input
                  type="email"
                  required
                  placeholder="e.g. admin@quarkshield.ai or designated root email"
                  value={newOpEmail}
                  onChange={(e) => setNewOpEmail(e.target.value)}
                  style={{
                    width: '100%',
                    background: 'rgba(15, 23, 42, 0.03)',
                    border: '1px solid var(--border-normal)',
                    borderRadius: '6px',
                    padding: '0.55rem 0.85rem',
                    color: 'var(--text-primary)',
                    fontSize: '0.88rem',
                    outline: 'none'
                  }}
                />
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0.75rem' }}>
                <div>
                  <label style={{ display: 'block', fontSize: '0.82rem', color: 'var(--text-secondary)', marginBottom: '0.35rem', fontWeight: 600 }}>
                    Control Plane Role *
                  </label>
                  <select
                    value={newOpRole}
                    onChange={(e) => setNewOpRole(e.target.value as any)}
                    style={{
                      width: '100%',
                      background: '#ffffff',
                      color: 'var(--text-primary)',
                      border: '1px solid var(--border-normal)',
                      borderRadius: '6px',
                      padding: '0.55rem 0.75rem',
                      fontSize: '0.85rem',
                      outline: 'none'
                    }}
                  >
                    <option value="root_admin">Root Master Admin</option>
                    <option value="secops_lead">Platform SecOps Lead</option>
                    <option value="support_engineer">Tier-3 Support Escalations</option>
                    <option value="compliance_auditor">SOC2 / FedRAMP Auditor</option>
                  </select>
                </div>

                <div>
                  <label style={{ display: 'block', fontSize: '0.82rem', color: 'var(--text-secondary)', marginBottom: '0.35rem', fontWeight: 600 }}>
                    Required 2FA Method *
                  </label>
                  <select
                    value={newOpMfaType}
                    onChange={(e) => setNewOpMfaType(e.target.value as any)}
                    style={{
                      width: '100%',
                      background: '#ffffff',
                      color: 'var(--text-primary)',
                      border: '1px solid var(--border-normal)',
                      borderRadius: '6px',
                      padding: '0.55rem 0.75rem',
                      fontSize: '0.85rem',
                      outline: 'none'
                    }}
                  >
                    <option value="Hardware Security Key (YubiKey)">Hardware Key (YubiKey)</option>
                    <option value="FIDO2 / WebAuthn">FIDO2 / Touch ID / WebAuthn</option>
                    <option value="TOTP Authenticator">TOTP (Google/Microsoft Auth)</option>
                  </select>
                </div>
              </div>

              {/* Role Scope Preview */}
              <div style={{
                background: 'rgba(15, 23, 42, 0.018)',
                borderRadius: '8px',
                padding: '0.85rem',
                border: '1px solid var(--border-normal)',
                fontSize: '0.78rem',
                color: 'var(--text-secondary)'
              }}>
                <strong style={{ color: '#0f172a', display: 'block', marginBottom: '0.25rem' }}>
                  Role Privileges Summary:
                </strong>
                {newOpRole === 'root_admin' && (
                  <span>Full control plane authority: physical tenant provisioning, server port allocation, master license key generation, and operator management.</span>
                )}
                {newOpRole === 'secops_lead' && (
                  <span>Governance of PQC algorithms (ML-KEM, ML-DSA, SLH-DSA), hybrid TLS handshakes, and cryptographic risk scoring policies.</span>
                )}
                {newOpRole === 'support_engineer' && (
                  <span>Full Support Mirror access into customer portals, machine synchronization inspection, and diagnostic troubleshooting.</span>
                )}
                {newOpRole === 'compliance_auditor' && (
                  <span>Read-only attestation reporting, SOC2 / FedRAMP evidence generation, and cryptographic certificate chain auditing.</span>
                )}
              </div>

              {/* Enforce 2FA Disclaimer */}
              <div style={{
                display: 'flex',
                alignItems: 'center',
                gap: '0.5rem',
                fontSize: '0.8rem',
                color: '#059669',
                background: 'rgba(5, 150, 105, 0.09)',
                padding: '0.5rem 0.75rem',
                borderRadius: '6px',
                border: '1px solid rgba(5, 150, 105, 0.25)'
              }}>
                <Lock size={14} />
                <span>Mandatory 2FA Enrollment enforced on initial console activation.</span>
              </div>

              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.75rem', marginTop: '0.5rem' }}>
                <button
                  type="button"
                  onClick={() => setShowAddOperatorModal(false)}
                  style={{
                    background: 'rgba(15, 23, 42, 0.03)',
                    border: '1px solid var(--border-normal)',
                    color: 'var(--text-secondary)',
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
                  style={{
                    background: 'linear-gradient(135deg, #0284c7 0%, #0284c7 100%)',
                    border: 'none',
                    color: '#ffffff',
                    borderRadius: '6px',
                    padding: '0.5rem 1.25rem',
                    fontSize: '0.85rem',
                    fontWeight: 700,
                    cursor: 'pointer',
                    boxShadow: '0 4px 12px rgba(2, 132, 199, 0.35)'
                  }}
                >
                  Issue Operator Invitation
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* MODAL: Operator Temporary Password Notice */}
      {showPasswordNoticeModal && (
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
            maxWidth: '500px',
            width: '100%',
            padding: '1.75rem',
            background: 'var(--bg-card)',
            border: '1px solid rgba(2, 132, 199, 0.4)',
            borderRadius: '12px',
            boxShadow: '0 20px 50px rgba(15, 23, 42, 0.12)',
            display: 'flex',
            flexDirection: 'column',
            gap: '1rem'
          }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <h3 style={{ margin: 0, fontSize: '1.15rem', color: '#0f172a', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                <CheckCircle2 size={20} color="#0284c7" />
                {noticeType === 'invite' ? 'Platform Operator Invitation Dispatched' : 'Operator Password Reset Successfully'}
              </h3>
              <button
                type="button"
                onClick={() => {
                  setShowPasswordNoticeModal(false);
                  setCopiedNoticePassword(false);
                }}
                style={{ background: 'none', border: 'none', color: 'var(--text-muted)', cursor: 'pointer' }}
              >
                <X size={18} />
              </button>
            </div>

            <p style={{ margin: 0, fontSize: '0.85rem', color: 'var(--text-secondary)', lineHeight: 1.5 }}>
              An official credential email has been dispatched from <strong style={{ color: '#0284c7' }}>Support@quarkshield.ai</strong> to <strong style={{ color: '#0f172a' }}>{noticeRecipient}</strong>.
            </p>

            <div style={{
              background: '#ffffff',
              border: '1px solid rgba(2, 132, 199, 0.3)',
              borderRadius: '8px',
              padding: '1rem',
              display: 'flex',
              flexDirection: 'column',
              gap: '0.5rem'
            }}>
              <div style={{ fontSize: '0.75rem', textTransform: 'uppercase', color: '#475569', letterSpacing: '0.05em', fontWeight: 600 }}>
                Generated Temporary Password
              </div>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '0.75rem' }}>
                <span style={{ fontFamily: 'monospace', fontSize: '1.3rem', color: '#0284c7', fontWeight: 700, letterSpacing: '0.08em' }}>
                  {noticeTempPassword}
                </span>
                <button
                  type="button"
                  onClick={() => {
                    navigator.clipboard.writeText(noticeTempPassword);
                    setCopiedNoticePassword(true);
                    setTimeout(() => setCopiedNoticePassword(false), 2500);
                  }}
                  style={{
                    background: copiedNoticePassword ? 'rgba(5, 150, 105, 0.16)' : 'rgba(2, 132, 199, 0.135)',
                    border: `1px solid ${copiedNoticePassword ? 'rgba(5, 150, 105, 0.4)' : 'rgba(2, 132, 199, 0.4)'}`,
                    color: copiedNoticePassword ? '#059669' : '#0284c7',
                    padding: '0.4rem 0.75rem',
                    borderRadius: '6px',
                    fontSize: '0.8rem',
                    cursor: 'pointer',
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: '0.35rem',
                    fontWeight: 600
                  }}
                >
                  {copiedNoticePassword ? <Check size={14} /> : <Copy size={14} />}
                  {copiedNoticePassword ? 'Copied!' : 'Copy'}
                </button>
              </div>
            </div>

            <div style={{
              background: 'rgba(220, 38, 38, 0.09)',
              border: '1px solid rgba(220, 38, 38, 0.25)',
              borderRadius: '6px',
              padding: '0.65rem 0.85rem',
              fontSize: '0.8rem',
              color: '#dc2626',
              display: 'flex',
              alignItems: 'flex-start',
              gap: '0.5rem'
            }}>
              <AlertTriangle size={16} color="#dc2626" style={{ flexShrink: 0, marginTop: '2px' }} />
              <div>
                <strong>Mandatory Password Update Enforced:</strong> The operator will be required to replace this temporary password with a new personal password immediately upon first sign-in.
              </div>
            </div>

            <div style={{ display: 'flex', justifyContent: 'flex-end', marginTop: '0.5rem' }}>
              <button
                type="button"
                onClick={() => {
                  setShowPasswordNoticeModal(false);
                  setCopiedNoticePassword(false);
                }}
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
                Understood & Close
              </button>
            </div>
          </div>
        </div>
      )}

      {/* MODAL: Reset 2FA Confirmation */}
      {operatorToReset2FA && (
        <div style={{
          position: 'fixed',
          top: 0,
          left: 0,
          right: 0,
          bottom: 0,
          backgroundColor: 'rgba(15, 23, 42, 0.06)',
          backdropFilter: 'blur(4px)',
          display: 'flex',
          justifyContent: 'center',
          alignItems: 'center',
          zIndex: 9999,
          padding: '1.5rem'
        }}>
          <div className="glass-panel" style={{
            maxWidth: '460px',
            width: '100%',
            padding: '1.75rem',
            background: 'var(--bg-card)',
            border: '1px solid rgba(217, 119, 6, 0.4)',
            borderRadius: '12px'
          }}>
            <h3 style={{ margin: '0 0 0.75rem 0', color: '#0f172a', fontSize: '1.15rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
              <Key size={18} color="#facc15" /> Reset Operator 2FA Security Token
            </h3>
            <p style={{ margin: '0 0 1rem 0', fontSize: '0.85rem', color: 'var(--text-secondary)', lineHeight: 1.5 }}>
              Are you sure you want to invalidate the active 2FA authenticator for <strong style={{ color: '#0f172a' }}>{operatorToReset2FA.email}</strong>? 
              Upon confirmation, the operator will be required to scan a fresh QR code and re-bind their authenticator app on their next login.
            </p>
            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.75rem' }}>
              <button
                type="button"
                onClick={() => setOperatorToReset2FA(null)}
                style={{
                  background: 'rgba(15, 23, 42, 0.03)',
                  border: '1px solid var(--border-normal)',
                  color: 'var(--text-secondary)',
                  borderRadius: '6px',
                  padding: '0.5rem 1rem',
                  fontSize: '0.85rem',
                  cursor: 'pointer'
                }}
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={handleConfirmReset2FA}
                style={{
                  background: 'linear-gradient(135deg, #b45309 0%, #b45309 100%)',
                  border: 'none',
                  color: '#ffffff',
                  borderRadius: '6px',
                  padding: '0.5rem 1.15rem',
                  fontSize: '0.85rem',
                  fontWeight: 700,
                  cursor: 'pointer'
                }}
              >
                Confirm 2FA Invalidation
              </button>
            </div>
          </div>
        </div>
      )}

      {/* MODAL: Delete Operator Confirmation */}
      {operatorToDelete && (
        <div style={{
          position: 'fixed',
          top: 0,
          left: 0,
          right: 0,
          bottom: 0,
          backgroundColor: 'rgba(15, 23, 42, 0.06)',
          backdropFilter: 'blur(4px)',
          display: 'flex',
          justifyContent: 'center',
          alignItems: 'center',
          zIndex: 9999,
          padding: '1.5rem'
        }}>
          <div className="glass-panel" style={{
            maxWidth: '460px',
            width: '100%',
            padding: '1.75rem',
            background: 'var(--bg-card)',
            border: '1px solid rgba(220, 38, 38, 0.4)',
            borderRadius: '12px'
          }}>
            <h3 style={{ margin: '0 0 0.75rem 0', color: '#dc2626', fontSize: '1.15rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
              <Trash2 size={18} color="#dc2626" /> Revoke Platform Operator Access
            </h3>
            <p style={{ margin: '0 0 1rem 0', fontSize: '0.85rem', color: 'var(--text-secondary)', lineHeight: 1.5 }}>
              Are you sure you want to permanently revoke control plane access for <strong style={{ color: '#0f172a' }}>{operatorToDelete.name} ({operatorToDelete.email})</strong>? 
              All active sessions will be terminated immediately.
            </p>
            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.75rem' }}>
              <button
                type="button"
                onClick={() => setOperatorToDelete(null)}
                style={{
                  background: 'rgba(15, 23, 42, 0.03)',
                  border: '1px solid var(--border-normal)',
                  color: 'var(--text-secondary)',
                  borderRadius: '6px',
                  padding: '0.5rem 1rem',
                  fontSize: '0.85rem',
                  cursor: 'pointer'
                }}
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={handleConfirmDeleteOperator}
                style={{
                  background: 'linear-gradient(135deg, #dc2626 0%, #b91c1c 100%)',
                  border: 'none',
                  color: '#ffffff',
                  borderRadius: '6px',
                  padding: '0.5rem 1.15rem',
                  fontSize: '0.85rem',
                  fontWeight: 700,
                  cursor: 'pointer'
                }}
              >
                Revoke Operator
              </button>
            </div>
          </div>
        </div>
      )}

      {/* User Deletion Confirmation Modal */}
      {userToDelete && (
        <div style={{
          position: 'fixed',
          top: 0,
          left: 0,
          right: 0,
          bottom: 0,
          backgroundColor: 'rgba(15, 23, 42, 0.06)',
          backdropFilter: 'blur(4px)',
          display: 'flex',
          justifyContent: 'center',
          alignItems: 'center',
          zIndex: 9999,
          padding: '1.5rem'
        }}>
          <div className="glass-panel" style={{
            maxWidth: '520px',
            width: '100%',
            padding: '1.75rem',
            background: 'var(--bg-card)',
            border: '1px solid rgba(220, 38, 38, 0.4)',
            borderRadius: '12px',
            display: 'flex',
            flexDirection: 'column',
            gap: '1.25rem',
            boxShadow: '0 12px 40px rgba(220, 38, 38, 0.044)'
          }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
              <div style={{ background: 'rgba(220, 38, 38, 0.135)', padding: '0.6rem', borderRadius: '8px', display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
                <AlertTriangle size={24} color="var(--accent-red)" />
              </div>
              <div>
                <h3 style={{ margin: 0, fontSize: '1.2rem', color: '#0f172a', fontWeight: 700 }}>
                  Confirm Permanent User Deletion
                </h3>
                <span style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>
                  This action cannot be undone.
                </span>
              </div>
            </div>

            <div style={{ background: 'rgba(220, 38, 38, 0.045)', border: '1px solid rgba(220, 38, 38, 0.2)', padding: '1rem', borderRadius: '8px', display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
              <p style={{ margin: 0, fontSize: '0.9rem', color: '#0f172a', lineHeight: '1.5' }}>
                Are you sure you want to delete user <strong>{userToDelete.email}</strong> {userToDelete.company ? `(${userToDelete.company})` : ''}?
              </p>
              <ul style={{ margin: '0.5rem 0 0 1.25rem', padding: 0, fontSize: '0.82rem', color: 'var(--text-secondary)', lineHeight: '1.6' }}>
                <li>Permanently deletes the user account record and session auth keys.</li>
                <li>Wipes all registered assets, compliance reports, and CMDB inventory data.</li>
                <li><strong>Stops and destroys isolated Docker containers:</strong> <code>quarkshield-app-{getSanitizedPrefix(userToDelete.email)}</code> & <code>quarkshield-db-{getSanitizedPrefix(userToDelete.email)}</code>.</li>
                <li>Permanently deletes the tenant client directory on the host server.</li>
              </ul>
            </div>

            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.75rem', marginTop: '0.5rem' }}>
              <button
                onClick={() => setUserToDelete(null)}
                disabled={isDeletingUser}
                className="btn-secondary"
                style={{ padding: '0.5rem 1.2rem', fontSize: '0.88rem' }}
              >
                Cancel
              </button>
              <button
                onClick={handleConfirmDeleteUser}
                disabled={isDeletingUser}
                className="btn-primary"
                style={{
                  padding: '0.5rem 1.2rem',
                  fontSize: '0.88rem',
                  background: 'linear-gradient(to right, #dc2626, #dc2626)',
                  color: '#ffffff',
                  fontWeight: 600
                }}
              >
                {isDeletingUser ? 'Tearing Down Environment...' : 'Confirm Permanent Delete'}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* ========================================================================= */}
      {/* MODAL: CORPORATE & PARTNER ONBOARDING (Inside Admin Panel) */}
      {/* ========================================================================= */}
      {showOnboardModal && (
        <div style={{
          position: 'fixed',
          top: 0,
          left: 0,
          right: 0,
          bottom: 0,
          background: 'rgba(15, 23, 42, 0.06)',
          backdropFilter: 'blur(8px)',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          zIndex: 1000,
          padding: '1.5rem'
        }}>
          <div className="glass-panel" style={{
            background: 'var(--bg-sidebar)',
            maxWidth: '620px',
            width: '100%',
            borderRadius: '12px',
            border: '1px solid rgba(2, 132, 199, 0.35)',
            boxShadow: '0 16px 48px rgba(15, 23, 42, 0.12)',
            display: 'flex',
            flexDirection: 'column',
            overflow: 'hidden'
          }}>
            {/* Modal Header */}
            <div style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              padding: '1.25rem 1.5rem',
              borderBottom: '1px solid #e2e8f0'
            }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
                <Building size={20} color="var(--accent-cyan)" />
                <h3 style={{ margin: 0, fontSize: '1.2rem', fontWeight: 700, color: '#0f172a' }}>
                  Onboard Corporate / Partner Fleet
                </h3>
              </div>
              <button
                onClick={() => {
                  setShowOnboardModal(false);
                  setOnboardSuccessData(null);
                  setOnboardError(null);
                }}
                style={{ background: 'none', border: 'none', color: 'var(--text-muted)', cursor: 'pointer' }}
              >
                <X size={20} />
              </button>
            </div>

            {/* Modal Body */}
            <div style={{ padding: '1.5rem', overflowY: 'auto', maxHeight: '75vh' }}>
              {onboardSuccessData ? (
                <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
                  <div style={{
                    padding: '1rem',
                    borderRadius: '8px',
                    background: 'rgba(5, 150, 105, 0.09)',
                    border: '1px solid var(--status-secure)',
                    display: 'flex',
                    alignItems: 'center',
                    gap: '0.75rem'
                  }}>
                    <CheckCircle2 size={24} color="var(--status-secure)" />
                    <div>
                      <h4 style={{ margin: '0 0 0.2rem 0', color: 'var(--status-secure)', fontSize: '1.05rem' }}>
                        Tenant Workspace Provisioned!
                      </h4>
                      <p style={{ margin: 0, fontSize: '0.85rem', color: 'var(--text-secondary)' }}>
                        Isolated container workspace created for <strong>{onboardSuccessData.displayName}</strong>.
                      </p>
                    </div>
                  </div>

                  <div style={{ background: 'rgba(15, 23, 42, 0.032)', padding: '1.2rem', borderRadius: '8px', display: 'flex', flexDirection: 'column', gap: '0.8rem', fontSize: '0.9rem' }}>
                    <div>
                      <span style={{ color: 'var(--text-muted)' }}>Tenant Subdomain: </span>
                      <a href={onboardSuccessData.subdomain} target="_blank" rel="noreferrer" style={{ color: 'var(--accent-cyan)', fontWeight: 600, textDecoration: 'none' }}>
                        {onboardSuccessData.subdomain} <ExternalLink size={14} style={{ display: 'inline' }} />
                      </a>
                    </div>
                    <div>
                      <span style={{ color: 'var(--text-muted)' }}>Cryptographic Master License Key: </span>
                      <code style={{ color: '#0f172a', wordBreak: 'break-all', display: 'block', marginTop: '0.3rem', padding: '0.4rem 0.6rem', background: 'rgba(15, 23, 42, 0.03)', borderRadius: '4px' }}>{onboardSuccessData.licenseKey}</code>
                    </div>
                    <div>
                      <span style={{ color: 'var(--text-muted)' }}>Subscription Tier: </span>
                      <span style={{ textTransform: 'uppercase', color: '#7c3aed', fontWeight: 600 }}>{onboardSuccessData.tier}</span> ({onboardSuccessData.seats} authorized seats)
                    </div>
                    <div>
                      <span style={{ color: 'var(--text-muted)' }}>2FA Security Policy: </span>
                      <span style={{ color: 'var(--status-secure)', fontWeight: 600 }}>{onboardSuccessData.twoFactorPolicy}</span>
                    </div>
                    <div>
                      <span style={{ color: 'var(--text-muted)' }}>Initial Admin: </span>
                      <span style={{ color: '#0f172a' }}>{onboardSuccessData.adminUser?.email}</span>
                    </div>
                  </div>

                  <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.75rem' }}>
                    <button
                      onClick={() => {
                        setShowOnboardModal(false);
                        setOnboardSuccessData(null);
                      }}
                      className="btn-primary"
                      style={{ padding: '0.6rem 1.4rem', borderRadius: '7px', fontWeight: 700, cursor: 'pointer' }}
                    >
                      Done & Return to Registry
                    </button>
                  </div>
                </div>
              ) : (
                <form onSubmit={handleOnboardSubmit} style={{ display: 'flex', flexDirection: 'column', gap: '1.2rem' }}>
                  <p style={{ margin: 0, fontSize: '0.88rem', color: 'var(--text-secondary)' }}>
                    Provision an enterprise client organization, create dedicated database routing, and generate signed fleet activation tokens.
                  </p>

                  {onboardError && (
                    <div style={{ padding: '0.75rem', borderRadius: '6px', background: 'rgba(220, 38, 38, 0.09)', border: '1px solid var(--status-vulnerable)', color: '#dc2626', fontSize: '0.85rem' }}>
                      {onboardError}
                    </div>
                  )}

                  {/* Org Name */}
                  <div>
                    <label style={{ display: 'block', fontSize: '0.85rem', fontWeight: 600, marginBottom: '0.35rem', color: 'var(--text-secondary)' }}>
                      Organization or Company Name *
                    </label>
                    <input
                      type="text"
                      placeholder="e.g. Acme Defense Labs"
                      value={onboardOrg}
                      onChange={(e) => setOnboardOrg(e.target.value)}
                      required
                      style={{ width: '100%', padding: '0.65rem 0.85rem', background: 'rgba(15, 23, 42, 0.024)', border: '1px solid #e2e8f0', borderRadius: '6px', color: '#0f172a' }}
                    />
                  </div>

                  {/* Subdomain */}
                  <div>
                    <label style={{ display: 'block', fontSize: '0.85rem', fontWeight: 600, marginBottom: '0.35rem', color: 'var(--text-secondary)' }}>
                      Subdomain Prefix (https://&lt;prefix&gt;.quarkshield.ai)
                    </label>
                    <input
                      type="text"
                      placeholder="acme"
                      value={onboardSubdomain}
                      onChange={(e) => setOnboardSubdomain(e.target.value)}
                      style={{ width: '100%', padding: '0.65rem 0.85rem', background: 'rgba(15, 23, 42, 0.024)', border: '1px solid #e2e8f0', borderRadius: '6px', color: '#0f172a', fontFamily: 'var(--font-mono)' }}
                    />
                  </div>

                  {/* Admin Work Email */}
                  <div>
                    <label style={{ display: 'block', fontSize: '0.85rem', fontWeight: 600, marginBottom: '0.35rem', color: 'var(--text-secondary)' }}>
                      Administrator Work Email *
                    </label>
                    <input
                      type="email"
                      placeholder="admin@acme.com"
                      value={onboardAdminEmail}
                      onChange={(e) => setOnboardAdminEmail(e.target.value)}
                      required
                      style={{ width: '100%', padding: '0.65rem 0.85rem', background: 'rgba(15, 23, 42, 0.024)', border: '1px solid #e2e8f0', borderRadius: '6px', color: '#0f172a' }}
                    />
                  </div>

                  {/* Tier & Seats */}
                  <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '1rem' }}>
                    <div>
                      <label style={{ display: 'block', fontSize: '0.85rem', fontWeight: 600, marginBottom: '0.35rem', color: 'var(--text-secondary)' }}>
                        Subscription Tier
                      </label>
                      <select
                        value={onboardTier}
                        onChange={(e) => setOnboardTier(e.target.value as any)}
                        style={{ width: '100%', padding: '0.65rem 0.85rem', background: 'rgba(15, 23, 42, 0.04)', border: '1px solid #e2e8f0', borderRadius: '6px', color: '#0f172a' }}
                      >
                        <option value="corporate">Corporate Fleet</option>
                        <option value="partner">Managed Security Partner (MSSP)</option>
                      </select>
                    </div>
                    <div>
                      <label style={{ display: 'block', fontSize: '0.85rem', fontWeight: 600, marginBottom: '0.35rem', color: 'var(--text-secondary)' }}>
                        Endpoint Seat Quota
                      </label>
                      <input
                        type="number"
                        min="5"
                        max="50000"
                        value={onboardSeats}
                        onChange={(e) => setOnboardSeats(parseInt(e.target.value, 10) || 50)}
                        style={{ width: '100%', padding: '0.65rem 0.85rem', background: 'rgba(15, 23, 42, 0.024)', border: '1px solid #e2e8f0', borderRadius: '6px', color: '#0f172a' }}
                      />
                    </div>
                  </div>

                  {/* 2FA Security Policy */}
                  <div>
                    <label style={{ display: 'block', fontSize: '0.85rem', fontWeight: 600, marginBottom: '0.35rem', color: 'var(--text-secondary)' }}>
                      MFA / 2FA Enforcement Policy
                    </label>
                    <select
                      value={onboard2FAPolicy}
                      onChange={(e) => setOnboard2FAPolicy(e.target.value as any)}
                      style={{ width: '100%', padding: '0.65rem 0.85rem', background: 'rgba(15, 23, 42, 0.04)', border: '1px solid #e2e8f0', borderRadius: '6px', color: '#0f172a' }}
                    >
                      <option value="admins_only">Mandatory for Administrators Only (Recommended)</option>
                      <option value="mandatory">Mandatory for All Tenant Users</option>
                      <option value="optional">Optional / Self-Enrolled</option>
                    </select>
                  </div>

                  <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.75rem', marginTop: '0.5rem' }}>
                    <button
                      type="button"
                      onClick={() => setShowOnboardModal(false)}
                      className="btn-secondary"
                      style={{ padding: '0.65rem 1.25rem', borderRadius: '6px' }}
                    >
                      Cancel
                    </button>
                    <button
                      type="submit"
                      disabled={onboardingLoading}
                      className="btn-primary"
                      style={{ padding: '0.65rem 1.5rem', borderRadius: '6px', fontWeight: 700 }}
                    >
                      {onboardingLoading ? 'Provisioning Workspace...' : 'Instantiate Tenant & Issue Key'}
                    </button>
                  </div>
                </form>
              )}
            </div>
          </div>
        </div>
      )}
      {/* ========================================================================= */}
      {/* MODAL: STRIPE BESPOKE DEAL & PAYMENT LINK GENERATOR */}
      {/* ========================================================================= */}
      {showStripeDealModal && (
        <div style={{
          position: 'fixed',
          top: 0,
          left: 0,
          right: 0,
          bottom: 0,
          background: 'rgba(15, 23, 42, 0.06)',
          backdropFilter: 'blur(8px)',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          zIndex: 1000,
          padding: '1.5rem'
        }}>
          <div className="glass-panel" style={{
            background: 'var(--bg-sidebar)',
            maxWidth: '580px',
            width: '100%',
            borderRadius: '12px',
            border: '1.5px solid rgba(124, 58, 237, 0.45)',
            boxShadow: '0 20px 60px rgba(15, 23, 42, 0.12)',
            display: 'flex',
            flexDirection: 'column',
            overflow: 'hidden'
          }}>
            {/* Modal Header */}
            <div style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              padding: '1.25rem 1.5rem',
              borderBottom: '1px solid #e2e8f0',
              background: 'rgba(124, 58, 237, 0.045)'
            }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem' }}>
                <CreditCard size={20} color="#7c3aed" />
                <div>
                  <h3 style={{ margin: 0, fontSize: '1.15rem', fontWeight: 700, color: '#0f172a' }}>
                    Generate Stripe Payment Link
                  </h3>
                  <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>
                    Bespoke pricing for MSP Partners and Large Enterprises
                  </div>
                </div>
              </div>
              <button
                type="button"
                onClick={() => {
                  setShowStripeDealModal(false);
                  setCreatedDealUrl(null);
                  setCreatedDealId(null);
                  setInviteStatusMsg(null);
                }}
                style={{ background: 'none', border: 'none', color: 'var(--text-muted)', cursor: 'pointer', padding: '4px' }}
              >
                <X size={20} />
              </button>
            </div>

            {createdDealUrl ? (
              <div style={{ padding: '1.5rem', display: 'flex', flexDirection: 'column', gap: '1.2rem' }}>
                <div style={{
                  background: 'rgba(5, 150, 105, 0.09)',
                  border: '1px solid rgba(5, 150, 105, 0.35)',
                  borderRadius: '8px',
                  padding: '1rem',
                  display: 'flex',
                  alignItems: 'center',
                  gap: '0.75rem'
                }}>
                  <CheckCircle2 size={24} color="#059669" style={{ flexShrink: 0 }} />
                  <div>
                    <div style={{ fontWeight: 700, color: '#059669', fontSize: '0.95rem' }}>
                      Stripe Checkout Link Ready!
                    </div>
                    <div style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
                      A secure checkout session has been created on Stripe for <strong>{customDealForm.companyName || customDealForm.email}</strong>.
                    </div>
                  </div>
                </div>

                <div>
                  <label style={{ display: 'block', fontSize: '0.82rem', fontWeight: 600, marginBottom: '0.35rem', color: 'var(--text-secondary)' }}>
                    Stripe Checkout URL:
                  </label>
                  <div style={{ display: 'flex', gap: '0.5rem' }}>
                    <input
                      type="text"
                      readOnly
                      value={createdDealUrl}
                      style={{
                        flex: 1,
                        padding: '0.6rem 0.8rem',
                        background: 'rgba(15, 23, 42, 0.032)',
                        border: '1px solid #e2e8f0',
                        borderRadius: '6px',
                        color: '#0284c7',
                        fontSize: '0.84rem',
                        fontFamily: 'monospace'
                      }}
                    />
                    <button
                      type="button"
                      onClick={() => {
                        navigator.clipboard.writeText(createdDealUrl);
                        setDealCopySuccess(true);
                        setTimeout(() => setDealCopySuccess(false), 2500);
                      }}
                      className="btn-secondary"
                      style={{ padding: '0.6rem 0.9rem', fontSize: '0.82rem', display: 'inline-flex', alignItems: 'center', gap: '0.4rem', whiteSpace: 'nowrap' }}
                    >
                      {dealCopySuccess ? <Check size={14} color="#059669" /> : <Copy size={14} />}
                      {dealCopySuccess ? 'Copied' : 'Copy'}
                    </button>
                  </div>
                </div>

                {inviteStatusMsg && (
                  <div style={{ padding: '0.6rem 0.8rem', borderRadius: '6px', background: 'rgba(2, 132, 199, 0.09)', border: '1px solid rgba(2, 132, 199, 0.3)', color: '#0284c7', fontSize: '0.82rem' }}>
                    {inviteStatusMsg}
                  </div>
                )}

                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginTop: '0.5rem' }}>
                  <button
                    type="button"
                    onClick={() => {
                      setCreatedDealUrl(null);
                      setCreatedDealId(null);
                      setInviteStatusMsg(null);
                    }}
                    className="btn-secondary"
                    style={{ fontSize: '0.85rem', padding: '0.6rem 1rem' }}
                  >
                    Generate Another Link
                  </button>

                  {createdDealId && (
                    <button
                      type="button"
                      disabled={sendingInviteId === createdDealId}
                      onClick={() => handleSendInviteEmail(createdDealId)}
                      className="btn-primary"
                      style={{
                        fontSize: '0.85rem',
                        padding: '0.6rem 1.25rem',
                        display: 'inline-flex',
                        alignItems: 'center',
                        gap: '0.45rem',
                        background: 'linear-gradient(135deg, #0284c7 0%, #0284c7 100%)',
                        border: '1px solid rgba(2, 132, 199, 0.4)'
                      }}
                    >
                      <Send size={14} />
                      {sendingInviteId === createdDealId ? 'Sending...' : `Send Invoice to ${customDealForm.email}`}
                    </button>
                  )}
                </div>
              </div>
            ) : (
              <form onSubmit={handleCreateCustomDeal} style={{ padding: '1.5rem', display: 'flex', flexDirection: 'column', gap: '1rem' }}>
                <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '1rem' }}>
                  <div>
                    <label style={{ display: 'block', fontSize: '0.82rem', fontWeight: 600, marginBottom: '0.35rem', color: 'var(--text-secondary)' }}>
                      Organization / Partner Name *
                    </label>
                    <input
                      type="text"
                      required
                      placeholder="e.g. Example MSSP"
                      value={customDealForm.companyName}
                      onChange={(e) => setCustomDealForm(prev => ({ ...prev, companyName: e.target.value }))}
                      style={{
                        width: '100%',
                        padding: '0.65rem 0.8rem',
                        background: 'rgba(15, 23, 42, 0.028)',
                        border: '1px solid #e2e8f0',
                        borderRadius: '6px',
                        color: '#0f172a',
                        fontSize: '0.88rem'
                      }}
                    />
                  </div>

                  <div>
                    <label style={{ display: 'block', fontSize: '0.82rem', fontWeight: 600, marginBottom: '0.35rem', color: 'var(--text-secondary)' }}>
                      Contact Name
                    </label>
                    <input
                      type="text"
                      placeholder="e.g. John Doe"
                      value={customDealForm.contactName}
                      onChange={(e) => setCustomDealForm(prev => ({ ...prev, contactName: e.target.value }))}
                      style={{
                        width: '100%',
                        padding: '0.65rem 0.8rem',
                        background: 'rgba(15, 23, 42, 0.028)',
                        border: '1px solid #e2e8f0',
                        borderRadius: '6px',
                        color: '#0f172a',
                        fontSize: '0.88rem'
                      }}
                    />
                  </div>
                </div>

                <div>
                  <label style={{ display: 'block', fontSize: '0.82rem', fontWeight: 600, marginBottom: '0.35rem', color: 'var(--text-secondary)' }}>
                    Recipient Corporate Email *
                  </label>
                  <input
                    type="email"
                    required
                    placeholder="partner@defense-msp.com"
                    value={customDealForm.email}
                    onChange={(e) => setCustomDealForm(prev => ({ ...prev, email: e.target.value }))}
                    style={{
                      width: '100%',
                      padding: '0.65rem 0.8rem',
                      background: 'rgba(15, 23, 42, 0.028)',
                      border: '1px solid #e2e8f0',
                      borderRadius: '6px',
                      color: '#0f172a',
                      fontSize: '0.88rem'
                    }}
                  />
                </div>

                <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: '0.75rem' }}>
                  <div>
                    <label style={{ display: 'block', fontSize: '0.82rem', fontWeight: 600, marginBottom: '0.35rem', color: 'var(--text-secondary)' }}>
                      Deal Amount (USD) *
                    </label>
                    <input
                      type="number"
                      required
                      min="1"
                      step="1"
                      placeholder="4500"
                      value={customDealForm.amount}
                      onChange={(e) => setCustomDealForm(prev => ({ ...prev, amount: e.target.value }))}
                      style={{
                        width: '100%',
                        padding: '0.65rem 0.8rem',
                        background: 'rgba(15, 23, 42, 0.028)',
                        border: '1px solid #e2e8f0',
                        borderRadius: '6px',
                        color: '#0f172a',
                        fontSize: '0.88rem'
                      }}
                    />
                  </div>

                  <div>
                    <label style={{ display: 'block', fontSize: '0.82rem', fontWeight: 600, marginBottom: '0.35rem', color: 'var(--text-secondary)' }}>
                      Billing Frequency
                    </label>
                    <select
                      value={customDealForm.interval}
                      onChange={(e) => setCustomDealForm(prev => ({ ...prev, interval: e.target.value as any }))}
                      style={{
                        width: '100%',
                        padding: '0.65rem 0.8rem',
                        background: 'rgba(15, 23, 42, 0.028)',
                        border: '1px solid #e2e8f0',
                        borderRadius: '6px',
                        color: '#0f172a',
                        fontSize: '0.88rem'
                      }}
                    >
                      <option value="month">Monthly Recurring</option>
                      <option value="year">Annual Recurring</option>
                      <option value="one_time">One-Time Payment</option>
                    </select>
                  </div>

                  <div>
                    <label style={{ display: 'block', fontSize: '0.82rem', fontWeight: 600, marginBottom: '0.35rem', color: 'var(--text-secondary)' }}>
                      Allocated Seats
                    </label>
                    <input
                      type="number"
                      min="1"
                      value={customDealForm.seats}
                      onChange={(e) => setCustomDealForm(prev => ({ ...prev, seats: parseInt(e.target.value) || 50 }))}
                      style={{
                        width: '100%',
                        padding: '0.65rem 0.8rem',
                        background: 'rgba(15, 23, 42, 0.028)',
                        border: '1px solid #e2e8f0',
                        borderRadius: '6px',
                        color: '#0f172a',
                        fontSize: '0.88rem'
                      }}
                    />
                  </div>
                </div>

                <div>
                  <label style={{ display: 'block', fontSize: '0.82rem', fontWeight: 600, marginBottom: '0.35rem', color: 'var(--text-secondary)' }}>
                    Deal Description / Contract Note
                  </label>
                  <input
                    type="text"
                    value={customDealForm.description}
                    onChange={(e) => setCustomDealForm(prev => ({ ...prev, description: e.target.value }))}
                    style={{
                      width: '100%',
                      padding: '0.65rem 0.8rem',
                      background: 'rgba(15, 23, 42, 0.028)',
                      border: '1px solid #e2e8f0',
                      borderRadius: '6px',
                      color: '#0f172a',
                      fontSize: '0.88rem'
                    }}
                  />
                </div>

                <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.75rem', marginTop: '0.5rem' }}>
                  <button
                    type="button"
                    onClick={() => setShowStripeDealModal(false)}
                    className="btn-secondary"
                    style={{ padding: '0.65rem 1.25rem', borderRadius: '6px' }}
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    disabled={dealLoading}
                    className="btn-primary"
                    style={{
                      padding: '0.65rem 1.5rem',
                      borderRadius: '6px',
                      fontWeight: 700,
                      background: 'linear-gradient(135deg, #7c3aed 0%, #7e22ce 100%)',
                      border: 'none',
                      color: '#ffffff',
                      display: 'inline-flex',
                      alignItems: 'center',
                      gap: '0.5rem'
                    }}
                  >
                    {dealLoading ? (
                      <>
                        <RefreshCw size={15} className="spin" /> Generating Link on Stripe...
                      </>
                    ) : (
                      <>
                        <CreditCard size={15} /> Create Payment Link
                      </>
                    )}
                  </button>
                </div>
              </form>
            )}
          </div>
        </div>
      )}

      {clmDialogTenant && (
        <ClmLicenseDialog
          tenantName={clmDialogTenant}
          license={clmLicenses[clmDialogTenant.toLowerCase()]}
          defaults={clmDefaults}
          onChanged={(l) => setClmLicenses(prev => ({ ...prev, [l.tenant.toLowerCase()]: l }))}
          onClose={closeClmDialog}
        />
      )}
      {/* QSG posture token — shown exactly once after minting. */}
      {qsgTokenModal && (
        <div
          onClick={() => setQsgTokenModal(null)}
          style={{
            position: 'fixed', inset: 0, background: 'rgba(15, 23, 42, 0.048)',
            display: 'flex', alignItems: 'center', justifyContent: 'center', zIndex: 1000, padding: '1rem'
          }}
        >
          <div
            onClick={(e) => e.stopPropagation()}
            style={{
              background: 'var(--bg-elevated, #ffffff)', border: '1px solid var(--border-normal)',
              borderRadius: '10px', padding: '1.5rem', maxWidth: '560px', width: '100%',
              boxShadow: '0 10px 40px rgba(15, 23, 42, 0.12)'
            }}
          >
            <h3 style={{ margin: '0 0 0.5rem', color: 'var(--text-primary)', fontSize: '1.05rem' }}>
              QSG posture token for {qsgTokenModal.tenant}
            </h3>
            <p style={{ margin: '0 0 0.75rem', color: '#b45309', fontWeight: 600, fontSize: '0.8rem' }}>
              Copy this now — it will not be shown again. Set it as the QSG_PLATFORM_TOKEN
              environment variable for qsg-control (not in the config file).
            </p>
            <div style={{
              fontFamily: 'monospace', fontSize: '0.8rem', wordBreak: 'break-all',
              background: 'rgba(15, 23, 42, 0.032)', border: '1px solid var(--border-normal)',
              borderRadius: '6px', padding: '0.75rem', color: '#059669', marginBottom: '1rem'
            }}>
              {qsgTokenModal.token}
            </div>
            {qsgEmailMsg && (
              <p style={{ margin: '0 0 0.5rem', fontSize: '0.78rem', color: qsgEmailMsg.startsWith('Sent') ? '#059669' : '#dc2626' }}>
                {qsgEmailMsg}
              </p>
            )}
            <div style={{ display: 'flex', gap: '0.5rem', justifyContent: 'flex-end' }}>
              <button
                onClick={() => { try { navigator.clipboard.writeText(qsgTokenModal.token); } catch { /* ignore */ } }}
                style={{
                  background: 'rgba(2, 132, 199, 0.135)', border: '1px solid rgba(2, 132, 199, 0.4)',
                  color: '#0284c7', borderRadius: '6px', padding: '0.4rem 0.9rem', fontSize: '0.8rem',
                  fontWeight: 600, cursor: 'pointer'
                }}
              >
                Copy
              </button>
              <button
                onClick={() => handleEmailQsgToken(qsgTokenModal.tenant, qsgTokenModal.token)}
                disabled={emailingQsgToken}
                title="Email this token to the customer (only possible now — it is not recoverable later)"
                style={{
                  background: 'rgba(124, 58, 237, 0.135)', border: '1px solid rgba(124, 58, 237, 0.4)',
                  color: '#7c3aed', borderRadius: '6px', padding: '0.4rem 0.9rem', fontSize: '0.8rem',
                  fontWeight: 600, cursor: emailingQsgToken ? 'wait' : 'pointer', display: 'inline-flex',
                  alignItems: 'center', gap: '0.35rem'
                }}
              >
                <Mail size={13} /> {emailingQsgToken ? 'Sending…' : 'Email to customer'}
              </button>
              <button
                onClick={() => { setQsgTokenModal(null); setQsgEmailMsg(null); }}
                style={{
                  background: 'rgba(15, 23, 42, 0.036)', border: '1px solid var(--border-normal)',
                  color: 'var(--text-secondary)', borderRadius: '6px', padding: '0.4rem 0.9rem',
                  fontSize: '0.8rem', fontWeight: 600, cursor: 'pointer'
                }}
              >
                Done
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Super-admin 2FA (TOTP) enrol / status / disable */}
      {show2faModal && (
        <div
          onClick={closeTwoFaModal}
          style={{ position: 'fixed', top: 0, left: 0, right: 0, bottom: 0, background: 'rgba(15,23,42,0.45)', backdropFilter: 'blur(4px)', display: 'flex', alignItems: 'center', justifyContent: 'center', zIndex: 9999, padding: '1.5rem' }}
        >
          <div onClick={(e) => e.stopPropagation()} style={{ width: '100%', maxWidth: 440, background: '#ffffff', border: '1px solid #e2e8f0', borderRadius: 16, boxShadow: '0 20px 60px rgba(15,23,42,0.25)', padding: '1.75rem', maxHeight: '90vh', overflowY: 'auto' }}>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '1.1rem' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
                <div style={{ width: 38, height: 38, borderRadius: 10, background: 'rgba(2,132,199,0.1)', display: 'inline-flex', alignItems: 'center', justifyContent: 'center' }}>
                  <ShieldCheck size={20} color="#0284c7" />
                </div>
                <div>
                  <h3 style={{ margin: 0, fontSize: '1.05rem', fontWeight: 700, color: '#0f172a' }}>Two-Factor Authentication</h3>
                  <p style={{ margin: 0, fontSize: '0.76rem', color: '#64748b' }}>{currentUserEmail || 'Super Admin account'}</p>
                </div>
              </div>
              <button onClick={closeTwoFaModal} aria-label="Close" style={{ background: 'none', border: 'none', cursor: 'pointer', color: '#64748b', padding: 4 }}><X size={18} /></button>
            </div>

            {totpSuccess ? (
              <div style={{ textAlign: 'center' }}>
                <div style={{ width: 48, height: 48, borderRadius: '50%', background: 'rgba(5,150,105,0.13)', border: '1px solid rgba(5,150,105,0.4)', display: 'inline-flex', alignItems: 'center', justifyContent: 'center', marginBottom: '0.75rem' }}>
                  <CheckCircle2 size={26} color="#059669" />
                </div>
                <h4 style={{ margin: '0 0 0.35rem', fontSize: '1rem', color: '#0f172a' }}>Two-factor authentication enabled</h4>
                <p style={{ margin: '0 0 1rem', color: '#475569', fontSize: '0.83rem', lineHeight: 1.5 }}>You'll be asked for a code from your authenticator at every console sign-in.</p>
                {totpRecoveryCodes && totpRecoveryCodes.length > 0 && (
                  <div style={{ textAlign: 'left', margin: '0 0 1.1rem', padding: '0.85rem 1rem', background: 'rgba(217,119,6,0.07)', border: '1px solid rgba(217,119,6,0.3)', borderRadius: 8 }}>
                    <p style={{ margin: '0 0 0.5rem', fontSize: '0.77rem', fontWeight: 700, color: '#92400e' }}>Save these recovery codes now — shown only once. Each lets you sign in if you lose your authenticator.</p>
                    <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0.3rem 1rem', fontFamily: 'monospace', fontSize: '0.82rem', color: '#0f172a' }}>
                      {totpRecoveryCodes.map((rc) => (<span key={rc}>{rc}</span>))}
                    </div>
                    <button onClick={() => { navigator.clipboard.writeText(totpRecoveryCodes.join('\n')); alert('Recovery codes copied to clipboard.'); }} className="btn-secondary" style={{ marginTop: '0.6rem', padding: '0.3rem 0.7rem', fontSize: '0.72rem', display: 'inline-flex', alignItems: 'center', gap: '0.3rem' }}><Copy size={12} /> Copy codes</button>
                  </div>
                )}
                <button onClick={closeTwoFaModal} className="btn-primary" style={{ width: '100%', padding: '0.7rem', fontSize: '0.88rem', fontWeight: 600 }}>Done</button>
              </div>
            ) : twoFaEnabled === null ? (
              <p style={{ textAlign: 'center', color: '#64748b', fontSize: '0.85rem', padding: '1.5rem 0' }}>Checking status…</p>
            ) : twoFaEnabled && !disablingTwoFa ? (
              <div>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', padding: '0.7rem 0.9rem', background: 'rgba(5,150,105,0.08)', border: '1px solid rgba(5,150,105,0.3)', borderRadius: 8, color: '#047857', fontSize: '0.84rem', marginBottom: '1.1rem' }}>
                  <ShieldCheck size={16} /> <span>Two-factor authentication is <strong>enabled</strong> on this account.</span>
                </div>
                <button onClick={() => { setDisablingTwoFa(true); setTotpError(null); setTotpCode(''); }} className="btn-secondary" style={{ width: '100%', padding: '0.6rem', fontSize: '0.84rem', color: '#dc2626', borderColor: 'rgba(220,38,38,0.35)' }}>Disable 2FA</button>
              </div>
            ) : disablingTwoFa ? (
              <div>
                <p style={{ margin: '0 0 0.8rem', color: '#475569', fontSize: '0.84rem', lineHeight: 1.5 }}>Enter your current 6-digit authenticator code to turn off two-factor authentication.</p>
                <input value={totpCode} onChange={(e) => setTotpCode(e.target.value.replace(/\D/g, '').slice(0, 6))} onKeyDown={(e) => { if (e.key === 'Enter' && totpCode.length === 6) submitAdminTotpDisable(); }} placeholder="6-digit code" inputMode="numeric" autoComplete="one-time-code" style={{ width: '100%', boxSizing: 'border-box', padding: '0.65rem 0.8rem', fontSize: '0.95rem', letterSpacing: '0.2em', textAlign: 'center', border: '1px solid #e2e8f0', borderRadius: 8, marginBottom: '0.75rem', fontFamily: 'monospace', color: '#0f172a' }} />
                {totpError && (<div style={{ marginBottom: '0.75rem', padding: '0.5rem 0.75rem', background: 'rgba(220,38,38,0.08)', border: '1px solid rgba(220,38,38,0.3)', borderRadius: 6, color: '#dc2626', fontSize: '0.8rem' }}>{totpError}</div>)}
                <div style={{ display: 'flex', gap: '0.5rem' }}>
                  <button onClick={() => { setDisablingTwoFa(false); setTotpError(null); setTotpCode(''); }} className="btn-secondary" style={{ flex: 1, padding: '0.6rem', fontSize: '0.84rem' }}>Cancel</button>
                  <button onClick={submitAdminTotpDisable} disabled={totpLoading || totpCode.length !== 6} className="btn-primary" style={{ flex: 1, padding: '0.6rem', fontSize: '0.84rem', fontWeight: 600, background: '#dc2626', opacity: (totpLoading || totpCode.length !== 6) ? 0.6 : 1 }}>{totpLoading ? 'Disabling…' : 'Disable 2FA'}</button>
                </div>
              </div>
            ) : (
              <div>
                <div style={{ padding: '0.6rem 0.85rem', background: 'rgba(2,132,199,0.07)', border: '1px solid rgba(2,132,199,0.25)', borderRadius: 8, color: '#0b5d7a', fontSize: '0.8rem', textAlign: 'center', marginBottom: '1rem', lineHeight: 1.45 }}>
                  Scan the QR with Google Authenticator, Microsoft Authenticator or 1Password, then enter the 6-digit code to turn on 2FA.
                </div>
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', background: '#ffffff', border: '1px solid #e2e8f0', padding: '0.9rem', borderRadius: 10, margin: '0 auto 1rem', width: 176, height: 176, boxSizing: 'border-box', boxShadow: '0 4px 20px rgba(15,23,42,0.1)' }}>
                  {totpSetup?.qrDataUrl ? (
                    <img src={totpSetup.qrDataUrl} alt="Authenticator setup QR code" width={148} height={148} style={{ imageRendering: 'pixelated' }} />
                  ) : totpError ? (
                    <span style={{ fontSize: '0.78rem', color: '#dc2626', textAlign: 'center' }}>Couldn't load the QR. <button onClick={startAdminTotpSetup} style={{ background: 'none', border: 'none', color: '#0284c7', cursor: 'pointer', textDecoration: 'underline', padding: 0, fontSize: '0.78rem' }}>Retry</button></span>
                  ) : (
                    <span style={{ fontSize: '0.78rem', color: '#64748b' }}>Generating secure QR…</span>
                  )}
                </div>
                <div style={{ marginBottom: '1rem' }}>
                  <span style={{ display: 'block', fontSize: '0.7rem', color: '#64748b', marginBottom: '0.3rem', textAlign: 'center' }}>Manual key (Base32)</span>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', justifyContent: 'center' }}>
                    <code style={{ background: 'rgba(2,132,199,0.08)', padding: '0.35rem 0.6rem', borderRadius: 4, fontSize: '0.78rem', color: '#0b5d7a', border: '1px solid rgba(2,132,199,0.25)', fontFamily: 'monospace', wordBreak: 'break-all' }}>{totpSetup?.secret || '····················'}</code>
                    <button onClick={() => { if (!totpSetup?.secret) return; navigator.clipboard.writeText(totpSetup.secret); alert('Secret key copied to clipboard.'); }} disabled={!totpSetup?.secret} className="btn-secondary" style={{ padding: '0.35rem 0.6rem', fontSize: '0.72rem' }}><Copy size={12} /></button>
                  </div>
                </div>
                <label style={{ display: 'block', fontSize: '0.72rem', fontWeight: 700, letterSpacing: '0.04em', color: '#64748b', marginBottom: '0.35rem' }}>VERIFICATION CODE</label>
                <input value={totpCode} onChange={(e) => setTotpCode(e.target.value.replace(/\D/g, '').slice(0, 6))} onKeyDown={(e) => { if (e.key === 'Enter' && totpCode.length === 6 && !!totpSetup) submitAdminTotpVerify(); }} placeholder="Enter 6-digit code" inputMode="numeric" autoComplete="one-time-code" style={{ width: '100%', boxSizing: 'border-box', padding: '0.65rem 0.8rem', fontSize: '0.95rem', letterSpacing: '0.2em', textAlign: 'center', border: '1px solid #e2e8f0', borderRadius: 8, marginBottom: '0.75rem', fontFamily: 'monospace', color: '#0f172a' }} />
                {totpError && totpSetup && (<div style={{ marginBottom: '0.75rem', padding: '0.5rem 0.75rem', background: 'rgba(220,38,38,0.08)', border: '1px solid rgba(220,38,38,0.3)', borderRadius: 6, color: '#dc2626', fontSize: '0.8rem' }}>{totpError}</div>)}
                <button onClick={submitAdminTotpVerify} disabled={totpLoading || totpCode.length !== 6 || !totpSetup} className="btn-primary" style={{ width: '100%', padding: '0.7rem', fontSize: '0.88rem', fontWeight: 600, opacity: (totpLoading || totpCode.length !== 6 || !totpSetup) ? 0.6 : 1 }}>{totpLoading ? 'Verifying…' : 'Verify & Enable 2FA'}</button>
              </div>
            )}
          </div>
        </div>
      )}
    </>
  );
};

