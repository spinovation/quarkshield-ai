/**
 * Internal signing-key role classification + forgery-impact rollup (axis #3,
 * Phase 1). See docs/INTERNAL_SIGNING_KEYS_DESIGN.md §3, §6, §7.
 *
 * This module is PURE (no DB, no I/O) so it is unit-testable and so the honesty
 * rules are provable:
 *   - A1 (lib/fipsAlgorithmStatus) is the ONLY grader. signingRole LABELS a
 *     role; it never grades. The caller passes the already-A1-graded status in.
 *   - Role is DERIVED from asset type/name/purpose and records the rule that
 *     fired, so a label is always explainable.
 *   - Fleet-scale consumer counts ("N hosts would trust forged binaries") are
 *     Phase 3 (agent-gated edge wiring). Phase 1 emits the per-key forgery
 *     SENTENCE (what a forgery enables) + the role, and says plainly that
 *     consumer counts are not yet measured.
 */
import { FipsStatus } from './fipsAlgorithmStatus';
import { SEVERITY } from './certSignature';
import { classifyPurpose } from './threatGraph/cryptoPurpose';

export type SigningRole =
  | 'code_signing'
  | 'token_signing'
  | 'federation_signing'
  | 'artifact_signing'
  | 'ssh_host'
  | 'ssh_user_or_ca'
  | 'git_signing'
  | 'provenance_signing'
  | 'kms_sign_key';

export type Confidence = 'high' | 'medium' | 'low';

export interface SigningRoleInput {
  type: string;
  name: string;
  algorithm: string;
  purpose?: string | null;   // optional: the stored crypto purpose; computed if absent
  path?: string | null;
  description?: string | null;
  source?: string | null;    // e.g. 'endpoint', 'cloud_kms', 'enterprise_pki', 'git_repo'
}

export interface SigningRoleResult {
  role: SigningRole | null;  // null = not an internal signing key (e.g. a web TLS cert, a KEX key)
  confidence: Confidence;
  rule_id: string;
}

/** Human label per role, for UI grouping. */
export const SIGNING_ROLE_LABEL: Record<SigningRole, string> = {
  code_signing: 'Code signing',
  token_signing: 'Token / JWT signing',
  federation_signing: 'Federation (SAML/OIDC) signing',
  artifact_signing: 'Artifact / supply-chain signing',
  ssh_host: 'SSH host key',
  ssh_user_or_ca: 'SSH user / CA key',
  git_signing: 'Git commit/tag signing',
  provenance_signing: 'Build provenance signing',
  kms_sign_key: 'KMS/HSM signing key',
};

/**
 * The forgery sentence per role — "forge this key and an attacker can …".
 * This is the differentiating copy (design §7); it is role-driven and never
 * claims a measured consumer count.
 */
export const FORGERY_SENTENCE: Record<SigningRole, string> = {
  code_signing: 'forge this key and an attacker ships malware your fleet installs as first-party, signed code.',
  token_signing: 'forge this key and an attacker mints a valid session/JWT for any identity — auth bypass with no password.',
  federation_signing: 'forge this key and an attacker impersonates your identity provider and forges SAML/OIDC assertions for any user.',
  artifact_signing: 'forge this key and an attacker poisons your software supply chain with artifacts that pass signature verification.',
  ssh_host: 'forge this key and an attacker impersonates the server and MITMs administrator SSH sessions undetected.',
  ssh_user_or_ca: 'forge this key and an attacker authenticates as a trusted user, or (for an SSH CA) mints host and user certificates at will.',
  git_signing: 'forge this key and an attacker produces poisoned commits/tags that pass verified-history checks.',
  provenance_signing: 'forge this key and an attacker fabricates build provenance (SLSA/in-toto), laundering malicious builds as trusted.',
  kms_sign_key: 'forge this key and an attacker can sign anything your systems trust it to sign — exact blast radius depends on what consumes it.',
};

const has = (re: RegExp, s: string) => re.test(s);

/**
 * Classify one signing-capable asset into exactly one signing role, or null.
 * Rules run strongest-signal-first; each records its rule_id.
 */
export const classifySigningRole = (a: SigningRoleInput): SigningRoleResult => {
  const type = (a.type || '').toLowerCase();
  const text = `${a.name || ''} ${a.description || ''} ${a.path || ''}`.toLowerCase();
  const src = (a.source || '').toLowerCase();
  const purpose = a.purpose || classifyPurpose({
    type: a.type, name: a.name, algorithm: a.algorithm, description: a.description,
  });

  // --- Strong name/context signals (win over the coarse purpose flag) ---------
  if (has(/\bsaml\b/, text)) return { role: 'federation_signing', confidence: 'high', rule_id: 'name:saml' };
  if (has(/\boidc\b|\bjwt\b|jwks|id[_ -]?token|access[_ -]?token|oauth/, text))
    return { role: 'token_signing', confidence: 'high', rule_id: 'name:token' };
  if (has(/cosign|sigstore|\bnotary\b|fulcio|rekor|\bnotation\b/, text))
    return { role: 'artifact_signing', confidence: 'high', rule_id: 'name:artifact' };
  if (has(/\bslsa\b|in[_ -]?toto|provenance|attestation/, text))
    return { role: 'provenance_signing', confidence: 'high', rule_id: 'name:provenance' };
  if (has(/gitsign|git[_ -]?sign|commit[_ -]?sign|tag[_ -]?sign|\.git\b/, text))
    return { role: 'git_signing', confidence: 'high', rule_id: 'name:git' };
  if (has(/authenticode|developer id|codesign|code[_ -]?sign|signtool|jarsign|\bmsix\b/, text))
    return { role: 'code_signing', confidence: 'high', rule_id: 'name:codesign' };
  // GPG/PGP that signs packages (rpm/deb/apt/yum) is code signing; bare gpg stays below.
  if (has(/\b(gpg|pgp)\b/, text) && has(/rpm|deb|dpkg|apt\b|yum|package|repo(sitory)? sign/, text))
    return { role: 'code_signing', confidence: 'high', rule_id: 'name:gpg-package' };

  // --- SSH (type or text) -----------------------------------------------------
  if (type === 'ssh_key' || has(/\bssh\b/, text) || purpose === 'ssh_authentication') {
    if (has(/ssh[_ -]?host|host[_ -]?key|host ca|known_hosts|hostkey/, text))
      return { role: 'ssh_host', confidence: 'high', rule_id: 'ssh:host' };
    return { role: 'ssh_user_or_ca', confidence: type === 'ssh_key' ? 'high' : 'medium', rule_id: 'ssh:user-or-ca' };
  }

  // --- Purpose-based fallback (coarse) ---------------------------------------
  if (purpose === 'code_or_data_signing' || has(/\b(sign|signing)\b/, text)) {
    // A KMS/HSM/vault key whose purpose is SIGN: role depends on what consumes
    // it, so label kms_sign_key rather than guess a specific role.
    if (src === 'cloud_kms' || src === 'enterprise_pki' || type === 'asymmetric_key' ||
        has(/\bkms\b|\bhsm\b|key ?vault|cloudhsm|keyring|vault/, text))
      return { role: 'kms_sign_key', confidence: 'medium', rule_id: 'purpose:sign-kms' };
    return { role: 'code_signing', confidence: 'low', rule_id: 'purpose:sign-generic' };
  }

  // Not an internal signing key (web TLS certs → #1, CA hierarchy → #2, KEX → HNDL).
  return { role: null, confidence: 'low', rule_id: 'none' };
};

// ---------------------------------------------------------------------------
// Inventory rollup (pure): group graded+classified keys by role, worst-first.
// ---------------------------------------------------------------------------

export interface SigningKeyGraded {
  id: string;
  name: string;
  algorithm: string;
  keyBits: number | null;
  status: FipsStatus;          // from A1 — the caller grades, never this module
  pqSignature: boolean;
  role: SigningRole;
  confidence: Confidence;
  rule_id: string;
  source: string | null;
}

export interface SigningKeyView extends SigningKeyGraded {
  statusSeverity: number;
  forgery: string;             // the role's forgery sentence
}

export interface SigningRoleGroup {
  role: SigningRole;
  label: string;
  count: number;
  worstStatus: FipsStatus;
  forgeableCount: number;      // keys that are NOT pq (Shor-forgeable)
  keys: SigningKeyView[];      // worst-first
}

export interface SigningInventory {
  measured: boolean;
  totalKeys: number;
  forgeableKeys: number;       // classical signing keys (Shor-forgeable)
  pqKeys: number;
  worstStatus: FipsStatus;
  groups: SigningRoleGroup[];  // ordered by worst status, then size
  headline: string;
  scopeNote: string;           // honesty: consumer counts are Phase 3
}

const sev = (s: FipsStatus) => SEVERITY[s] ?? 0;
const worstOf = (items: { status: FipsStatus }[]): FipsStatus =>
  items.reduce<FipsStatus>((w, c) => (sev(c.status) > sev(w) ? c.status : w),
    (items[0]?.status ?? 'unknown'));

/** Build the consolidated inventory from already-graded+classified keys. */
export const buildSigningInventory = (keys: SigningKeyGraded[]): SigningInventory => {
  if (!keys || keys.length === 0) {
    return {
      measured: false, totalKeys: 0, forgeableKeys: 0, pqKeys: 0, worstStatus: 'unknown',
      groups: [],
      headline: 'No internal signing keys found in the current inventory.',
      scopeNote: 'Internal signing keys are discovered from connector, fleet-agent and git findings. None are present in scope yet.',
    };
  }

  const byRole = new Map<SigningRole, SigningKeyView[]>();
  for (const k of keys) {
    const view: SigningKeyView = { ...k, statusSeverity: sev(k.status), forgery: FORGERY_SENTENCE[k.role] };
    const arr = byRole.get(k.role) || [];
    arr.push(view);
    byRole.set(k.role, arr);
  }

  const groups: SigningRoleGroup[] = [...byRole.entries()].map(([role, ks]) => {
    ks.sort((a, b) => b.statusSeverity - a.statusSeverity);
    return {
      role,
      label: SIGNING_ROLE_LABEL[role],
      count: ks.length,
      worstStatus: worstOf(ks),
      forgeableCount: ks.filter(k => !k.pqSignature).length,
      keys: ks,
    };
  });
  groups.sort((a, b) => sev(b.worstStatus) - sev(a.worstStatus) || b.count - a.count);

  const forgeableKeys = keys.filter(k => !k.pqSignature).length;
  const pqKeys = keys.filter(k => k.pqSignature).length;
  const codeN = byRole.get('code_signing')?.length ?? 0;
  const tokenN = (byRole.get('token_signing')?.length ?? 0) + (byRole.get('federation_signing')?.length ?? 0);

  const headline = forgeableKeys > 0
    ? `${forgeableKeys} of ${keys.length} internal signing key(s) are Shor-forgeable` +
      (codeN || tokenN ? `, including ${codeN} code-signing and ${tokenN} token/federation key(s)` : '') +
      ' — forging any mints trust across your fleet.'
    : `All ${keys.length} internal signing key(s) in scope use post-quantum signatures.`;

  return {
    measured: true,
    totalKeys: keys.length,
    forgeableKeys,
    pqKeys,
    worstStatus: worstOf(keys),
    groups,
    headline,
    scopeNote: 'Keys are graded via A1 and grouped by signing role. The forgery sentence states what a forged key enables; fleet-scale consumer counts ("how many systems trust this key") are measured by agent edge-wiring in Phase 3 and are not yet shown.',
  };
};
