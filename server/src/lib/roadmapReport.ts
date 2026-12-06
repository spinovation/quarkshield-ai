import pool from '../config/db';
import { assessSizeImpact, SizeImpact } from './threatGraph/sizeImpact';
import { CryptoPurpose } from './threatGraph/types';
import { fipsAlgorithmStatus, FipsStatus, FIPS_TABLE_VERSION } from './fipsAlgorithmStatus';
import { scorePosture, projectPosture, GradeDriver, PostureProjection, WEIGHTS, TARGET_GRADE } from './postureScore';

/**
 * PQC Executive Roadmap Report engine.
 *
 * Produces a structured, DETERMINISTIC assessment from the shared `assets`
 * inventory (all sources: endpoint / git_repo / cloud_kms / enterprise_pki /
 * pqc_proxy) for a single tenant OR the whole fleet (collective). All counts,
 * priorities, remediation mappings and roadmap actions are computed from data —
 * no AI-invented numbers. An optional AI-written executive-summary paragraph is
 * layered on top with a templated fallback (see generateNarrative()).
 */

export interface RoadmapScope {
  collective: boolean;      // true = fleet-wide across all tenants (super-admin)
  tenant?: string;          // tenant filter when not collective
}

export interface Priority {
  rank: number;
  title: string;            // e.g. "RSA-2048 key exchange"
  algorithm: string;
  count: number;
  severity: 'critical' | 'high' | 'medium' | 'low';
  exposure: string;         // human-readable dominant exposure
  score: number;
  rationale: string;
  purpose?: string;         // dominant CryptoPurpose for this algorithm group (CBOM purpose, P1)
  purposeLabel?: string;    // human label for the dominant purpose
  sizeImpact?: SizeImpact;  // "what breaks" size analysis for migrating this exposure (P2)
  fipsStatus?: FipsStatus;  // FIPS algorithm-approval status of the group's weakest instance (A1)
}

/**
 * FIPS ALGORITHM compliance posture (CMVP & FIPS mapping, Stage 1 / axis A1). Algorithm
 * approval only — CMVP module validation (axis A2) is not assessed yet, which is why
 * approved algorithms are counted as "module validation not determined", never "compliant".
 */
export interface FipsCompliance {
  tableVersion: string;          // FIPS_TABLE_VERSION provenance
  assessed: number;              // algorithm instances (excludes package/module rows)
  moduleRows: number;            // package/SBOM rows — axis A2, not assessed here
  byStatus: Record<FipsStatus, number>;
  disallowedNow: number;         // disallowed + non-FIPS — non-compliant regardless of CRQC timing
  approvedModuleUndetermined: number; // approved/PQC/acceptable algorithms whose CMVP module is not yet determined
  topDisallowed: { algorithm: string; count: number; standard: string; rationale: string }[];
  sunsetting: { algorithm: string; count: number; disallowedAfter: string; standard: string; draft: boolean }[];
  headline: string;
  note: string;                  // honesty statement rendered with the section
}

/** Threat urgency a cryptographic PURPOSE implies (decouples HNDL from forgery). */
export type PurposeUrgency = 'immediate_hndl' | 'forgery_planned' | 'hardening' | 'review';

export interface PurposeBreakdown {
  purpose: string;          // raw CryptoPurpose value (key_establishment, tls_certificate, ...)
  label: string;
  count: number;            // vulnerable assets with this purpose
  urgency: PurposeUrgency;
  urgencyLabel: string;
  standard: string;         // dominant NIST target for this purpose
}

// Purpose → urgency/label/standard. Mirrors the HNDL-vs-forgery split in
// docs/PQC_FUNCTIONAL_ANALYSIS_AND_REMEDIATION.md: key establishment is an
// IMMEDIATE Harvest-Now-Decrypt-Later concern; signatures/trust are a PLANNED
// forgery concern that only activates once a CRQC exists.
const PURPOSE_META: Record<string, { label: string; urgency: PurposeUrgency; urgencyLabel: string; standard: string }> = {
  key_establishment:    { label: 'Key establishment',   urgency: 'immediate_hndl',  urgencyLabel: 'Immediate — Harvest-Now-Decrypt-Later', standard: 'FIPS 203 (ML-KEM)' },
  rsa_key_transport:    { label: 'RSA key transport',    urgency: 'immediate_hndl',  urgencyLabel: 'Immediate — Harvest-Now-Decrypt-Later', standard: 'FIPS 203 (ML-KEM)' },
  tls_certificate:      { label: 'TLS certificate',      urgency: 'forgery_planned', urgencyLabel: 'Planned — signature forgery risk',      standard: 'FIPS 204 (ML-DSA)' },
  code_or_data_signing: { label: 'Code / data signing',  urgency: 'forgery_planned', urgencyLabel: 'Planned — signature forgery risk',      standard: 'FIPS 204 / 205' },
  ca_trust_anchor:      { label: 'CA trust anchor',      urgency: 'forgery_planned', urgencyLabel: 'Planned — signature forgery risk',      standard: 'FIPS 204 (ML-DSA)' },
  ssh_authentication:   { label: 'SSH authentication',   urgency: 'forgery_planned', urgencyLabel: 'Planned — signature forgery risk',      standard: 'FIPS 204 (ML-DSA)' },
  symmetric:            { label: 'Symmetric encryption', urgency: 'hardening',       urgencyLabel: 'Hardening — ensure AES-256',            standard: 'CNSA 2.0' },
  configuration:        { label: 'Crypto configuration', urgency: 'hardening',       urgencyLabel: 'Hardening — disable legacy ciphers',    standard: 'CNSA 2.0' },
  unknown:              { label: 'Unclassified',         urgency: 'review',          urgencyLabel: 'Review — purpose not yet classified',   standard: '—' },
};
const URGENCY_RANK: Record<PurposeUrgency, number> = { immediate_hndl: 0, forgery_planned: 1, hardening: 2, review: 3 };

/** PQC size-impact ("what breaks") summary across the inventory (P2). */
export interface MigrationFriction {
  signingAssets: number;       // assets whose signatures grow (cert/code/CA/SSH)
  kexAssets: number;           // assets whose key exchange grows (key establishment / RSA transport)
  firmwareOrRootAssets: number;// code-signing + CA trust-anchor — the fixed-slot risk
  headline: string;
  detail: string;
}
/**
 * Firmware / root-of-trust readiness — INFERRED, not measured (differentiation axis #4, interim).
 *
 * The platform does not yet read a device's actual firmware roots of trust
 * (UEFI Secure Boot PK/KEK/db, TPM endorsement key, silicon Boot Guard / AMD
 * PSB) — that is #4 Phase 0, which is agent-gated. Until an agent release ships
 * that measurement, this surfaces what the existing signing/CA inventory already
 * implies: the code-signing and CA-trust-anchor keys that, if an org signs
 * firmware or boot artifacts, would be the hardest to migrate (SLH-DSA
 * signatures are ≈7.9 KB and may not fit fixed secure-boot slots; fused silicon
 * roots cannot be rotated at all). It is explicitly flagged `inferred` so no
 * reader mistakes it for a measured firmware scan. See
 * docs/FIRMWARE_ROOTS_OF_TRUST_DESIGN.md §10.
 */
export interface FirmwareRootInference {
  inferred: true;               // ALWAYS inference, never a measurement
  codeSigningAssets: number;    // vulnerable code_or_data_signing keys
  caTrustAnchorAssets: number;  // vulnerable ca_trust_anchor keys
  inferredRootAssets: number;   // the two combined (== MigrationFriction.firmwareOrRootAssets)
  headline: string;
  detail: string;
  caveat: string;               // the "inferred, not a firmware scan" disclaimer
  measuredSuccessor: string;    // what #4 Phase 0 (agent-measured) will replace this with
}

/**
 * Build the firmware / root-of-trust inference from already-counted vulnerable
 * signing/CA assets. Pure (no DB) so it is unit-testable and so the honesty
 * caveat is guaranteed present on every path. `inferredRootAssets` is always
 * the sum of the two inputs — it never exceeds the signing inventory, because
 * it IS the signing inventory, re-read through a firmware lens.
 */
export const buildFirmwareRootInference = (
  codeSigningAssets: number,
  caTrustAnchorAssets: number
): FirmwareRootInference => {
  const inferredRootAssets = codeSigningAssets + caTrustAnchorAssets;
  return {
    inferred: true,
    codeSigningAssets,
    caTrustAnchorAssets,
    inferredRootAssets,
    headline: inferredRootAssets
      ? `${inferredRootAssets} signing / trust-anchor key(s) would be the hardest to migrate if any protect firmware or the boot chain.`
      : 'No code-signing or CA-trust-anchor keys in the current inventory to flag as firmware / root-of-trust candidates.',
    detail: inferredRootAssets
      ? `${codeSigningAssets} code/data-signing key(s) and ${caTrustAnchorAssets} CA trust-anchor(s) are classical. Where any of these sign firmware, boot artifacts or an immutable root of trust, PQC migration is not a config switch: SLH-DSA signatures are ≈7.9 KB, so fixed secure-boot signature slots or smartcard/HSM storage may need header re-layout or a hardware refresh. Fused silicon roots (Intel Boot Guard, AMD PSB) cannot be rotated at all — they track a hardware cycle.`
      : 'Nothing to infer: no signing or trust-anchor keys are present to flag as firmware / root-of-trust candidates.',
    caveat: 'Inferred from the signing / CA inventory — NOT a measured firmware scan. QuarkShield does not yet read device Secure Boot keys, TPM endorsement keys or silicon roots of trust; these counts are the signing keys that would be affected IF they protect firmware or boot.',
    measuredSuccessor: 'Differentiation axis #4 Phase 0 (agent-gated) replaces this inference with measured firmware roots — UEFI Secure Boot PK/KEK/db, TPM EK, and where readable silicon Boot Guard / AMD PSB — each graded against FIPS 204 / 205.',
  };
};

/** Resolve purpose metadata, defaulting unknown/legacy (NULL purpose) rows safely. */
export const purposeMeta = (purpose?: string | null) => PURPOSE_META[(purpose || 'unknown')] || PURPOSE_META.unknown;

export interface Remediation {
  finding: string;          // classical primitive / config
  replacement: string;      // NIST PQC replacement
  standard: string;         // FIPS 203/204/205 etc.
  effort: 'Low' | 'Medium' | 'High';
  how: string;
}

export interface RoadmapPhase {
  phase: string;
  window: string;
  mandate: string;
  status: 'Complete' | 'In progress' | 'Planned';
  actions: string[];
}

export interface TenantBreakdown {
  tenant: string;
  assets: number;
  vulnerable: number;
  vulnPct: number;
  topRisk: string;
}

export interface RoadmapReport {
  scopeLabel: string;       // the tenant name, or "All Tenants (Fleet)"
  collective: boolean;
  generatedAt: string;
  reportId: string;         // short human reference for the document
  riskGrade: string;        // A+ … F from the shared canonical scorer (lib/postureScore.ts)
  riskScore: number;        // 0 (best) … 100 (worst) — the score behind riskGrade
  gradeColor: string;       // display color for the letter grade
  gradeDrivers: GradeDriver[]; // per-factor contribution to the score ("what drives the grade")
  gradeWeights: { shor: number; hndl: number; config: number; pqc: number };
  targetGrade: string;      // the "B or better" roadmap target
  projection: PostureProjection; // projected grades after remediation scenarios
  totals: { tenants: number; machines: number; assets: number; vulnerable: number; pqcReady: number; hndlExposed: number; configFindings: number; avgRisk: number; vulnPct: number };
  mosca: { verdict: string; detail: string };
  priorities: Priority[];
  remediation: Remediation[];
  roadmap: RoadmapPhase[];
  purposeBreakdown: PurposeBreakdown[];  // vulnerable assets grouped by crypto purpose (P1)
  migrationFriction: MigrationFriction;  // PQC size-impact ("what breaks") summary (P2)
  firmwareRootInference: FirmwareRootInference; // firmware/root-of-trust readiness, INFERRED (axis #4 interim)
  fipsCompliance: FipsCompliance;        // FIPS algorithm-approval posture (CMVP/FIPS Stage 1)
  perTenant: TenantBreakdown[];   // populated for collective
  summary: string;                // narrative (AI or templated)
}

const SEVERITY_WEIGHT: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1 };
const EXPOSURE_WEIGHT: Record<string, number> = {
  git_repo: 1.3,        // hardcoded secrets in source = high leak exposure
  pqc_proxy: 1.3,       // in-flight / measured upstream TLS = HNDL wire exposure
  cloud_kms: 1.1,       // centralized cloud keys
  enterprise_pki: 1.1,  // centralized PKI keys
  endpoint: 1.0,
  endpoint_deploy: 1.0,
};
const SOURCE_LABEL: Record<string, string> = {
  git_repo: 'source repositories',
  pqc_proxy: 'in-flight TLS gateways',
  cloud_kms: 'cloud KMS vaults',
  enterprise_pki: 'enterprise PKI/vaults',
  endpoint: 'endpoints',
  endpoint_deploy: 'endpoints',
};

/** Normalize an algorithm string to a family used for remediation mapping. */
const algoFamily = (algo: string): string => {
  const a = (algo || '').toUpperCase();
  if (a.includes('ML-KEM') || a.includes('MLKEM') || a.includes('ML-DSA') || a.includes('MLDSA') || a.includes('SLH-DSA') || a.includes('KYBER') || a.includes('DILITHIUM')) return 'PQC';
  if (a.includes('RSA')) return 'RSA';
  if (a.includes('ECDSA')) return 'ECDSA';
  if (a.includes('ECDH')) return 'ECDH';
  if (a.includes('ECC') || a.includes('SECP') || a.includes('P-256') || a.includes('P-384') || a.includes('CURVE25519') || a.includes('X25519')) return 'ECC';
  if (a.includes('3DES') || a.includes('DES')) return '3DES';
  if (a.includes('MD5')) return 'MD5';
  if (a.includes('SHA-1') || a.includes('SHA1')) return 'SHA1';
  if (a.includes('TLS 1.2') || a.includes('TLSV1.2') || a.includes('TLS 1.0') || a.includes('TLS 1.1')) return 'TLS_LEGACY';
  if (a.includes('DH') || a.includes('DIFFIE')) return 'DH';
  if (a.includes('AES')) return 'AES';
  return 'OTHER';
};

const REMEDIATION_BY_FAMILY: Record<string, Remediation> = {
  RSA: { finding: 'RSA (key exchange & signatures)', replacement: 'ML-KEM-768 for key establishment; ML-DSA-65 for signatures', standard: 'NIST FIPS 203 / FIPS 204', effort: 'High', how: 'Re-issue certificates and rotate keys to composite/hybrid (X25519MLKEM768) TLS and ML-DSA signing; prioritize long-lived keys and externally reachable services.' },
  ECDSA: { finding: 'ECDSA signatures', replacement: 'ML-DSA-65 (or SLH-DSA for firmware/roots)', standard: 'NIST FIPS 204 / FIPS 205', effort: 'Medium', how: 'Migrate signing pipelines and code/firmware signing to ML-DSA; use SLH-DSA (stateless hash) for immutable roots of trust.' },
  ECDH: { finding: 'ECDH key exchange', replacement: 'Hybrid X25519MLKEM768 key establishment', standard: 'NIST FIPS 203', effort: 'Medium', how: 'Enable hybrid PQC key exchange on TLS 1.3 endpoints (OpenSSL 3.2+/BoringSSL) and VPN/IKEv2.' },
  ECC: { finding: 'Elliptic-curve keys', replacement: 'Hybrid X25519MLKEM768 (KEX) / ML-DSA (sig)', standard: 'NIST FIPS 203 / 204', effort: 'Medium', how: 'Replace classical ECC key exchange with hybrid ML-KEM; migrate ECDSA certs to ML-DSA.' },
  DH: { finding: 'Finite-field Diffie-Hellman', replacement: 'ML-KEM-768 (hybrid)', standard: 'NIST FIPS 203', effort: 'Medium', how: 'Retire classical DH groups; deploy hybrid ML-KEM key establishment.' },
  TLS_LEGACY: { finding: 'Legacy TLS (<1.3)', replacement: 'TLS 1.3 with hybrid X25519MLKEM768', standard: 'NIST FIPS 203 / NSA CNSA 2.0', effort: 'Medium', how: 'Enforce TLS 1.3 only and enable the hybrid PQC curve; front legacy backends with the QuarkShield hybrid TLS proxy where upgrades are blocked.' },
  '3DES': { finding: '3DES symmetric cipher', replacement: 'AES-256-GCM', standard: 'NIST SP 800-131A', effort: 'Low', how: 'Disable 3DES cipher suites; standardize on AES-256-GCM (quantum-resistant with 128-bit Grover margin).' },
  MD5: { finding: 'MD5 hashing', replacement: 'SHA-256 / SHA-3', standard: 'NIST FIPS 180-4 / 202', effort: 'Low', how: 'Replace MD5 in all integrity/signature contexts with SHA-256 or SHA-3.' },
  SHA1: { finding: 'SHA-1 hashing', replacement: 'SHA-256 / SHA-3', standard: 'NIST FIPS 180-4 / 202', effort: 'Low', how: 'Eliminate SHA-1 from certificates and signing; move to SHA-256/384.' },
};

/** One aggregated inventory group fed to the FIPS summarizer. */
export interface FipsGroupRow {
  algorithm: string; key_size: number | null; hash_algorithm: string | null;
  purpose: string | null; type: string | null; count: number;
}

/**
 * Pure, DB-free FIPS algorithm-compliance rollup. Computes status from the row's
 * algorithm/key_size/hash/purpose/type with the ONE resolver (fipsAlgorithmStatus.ts) — status
 * is never persisted, so every row (including legacy rows with a NULL purpose) is assessed
 * with the current FIPS_TABLE_VERSION.
 */
export const summarizeFipsCompliance = (rows: FipsGroupRow[]): FipsCompliance => summarizeFipsComplianceIndexed(rows).fc;

/** Same rollup plus algorithm → count of disallowed / non-FIPS instances (for priority scoring). */
export const summarizeFipsComplianceIndexed = (rows: FipsGroupRow[]): { fc: FipsCompliance; nonCompliantByAlgorithm: Map<string, number> } => {
  const byStatus: Record<FipsStatus, number> = {
    pq_approved: 0, approved: 0, acceptable: 0, restricted: 0, disallowed: 0, non_fips: 0, not_applicable: 0, unknown: 0,
  };
  const disallowed = new Map<string, { algorithm: string; count: number; standard: string; rationale: string }>();
  const sunset = new Map<string, { algorithm: string; count: number; disallowedAfter: string; standard: string; draft: boolean }>();
  const nonCompliantByAlgorithm = new Map<string, number>();

  for (const row of rows) {
    const n = Number(row.count) || 0;
    const res = fipsAlgorithmStatus({
      algorithm: row.algorithm, key_size: row.key_size, hash_algorithm: row.hash_algorithm,
      purpose: row.purpose, type: row.type,
    });
    byStatus[res.status] += n;
    const label = row.key_size && /RSA|DH|DSA/i.test(row.algorithm) && !/\d{3,}/.test(row.algorithm)
      ? `${row.algorithm}-${row.key_size}` : row.algorithm;
    if (res.status === 'disallowed' || res.status === 'non_fips') {
      nonCompliantByAlgorithm.set(row.algorithm, (nonCompliantByAlgorithm.get(row.algorithm) || 0) + n);
      const d = disallowed.get(label) || { algorithm: label, count: 0, standard: res.standard, rationale: res.rationale };
      d.count += n; disallowed.set(label, d);
    } else if (res.status === 'acceptable' && res.disallowedAfter) {
      const k = `${label}|${res.disallowedAfter}`;
      const s = sunset.get(k) || { algorithm: label, count: 0, disallowedAfter: res.disallowedAfter, standard: res.standard, draft: res.draft };
      s.count += n; sunset.set(k, s);
    }
  }

  const moduleRows = byStatus.not_applicable;
  const assessed = Object.values(byStatus).reduce((a, b) => a + b, 0) - moduleRows;
  const disallowedNow = byStatus.disallowed + byStatus.non_fips;
  const approvedModuleUndetermined = byStatus.approved + byStatus.pq_approved + byStatus.acceptable;
  const topDisallowed = Array.from(disallowed.values()).sort((a, b) => b.count - a.count).slice(0, 6);
  const sunsetting = Array.from(sunset.values())
    .sort((a, b) => a.disallowedAfter.localeCompare(b.disallowedAfter) || b.count - a.count).slice(0, 8);

  const nextSunset = sunsetting[0];
  const headline = assessed === 0
    ? 'No algorithm instances to assess for FIPS approval.'
    : `${disallowedNow} of ${assessed} algorithm instance(s) are not FIPS-compliant today (disallowed or non-FIPS)` +
      (byStatus.acceptable ? `; ${byStatus.acceptable} are approved but on a published sunset${nextSunset ? ` (earliest: ${nextSunset.algorithm} after ${nextSunset.disallowedAfter}${nextSunset.draft ? ', draft' : ''})` : ''}` : '') +
      (byStatus.unknown ? `; ${byStatus.unknown} not determined (missing key size or unrecognized)` : '') + '.';

  const fc: FipsCompliance = {
    tableVersion: FIPS_TABLE_VERSION, assessed, moduleRows, byStatus, disallowedNow,
    approvedModuleUndetermined, topDisallowed, sunsetting, headline,
    note: `FIPS ALGORITHM approval only (SP 800-131A Rev. 2, FIPS 186-5, FIPS 203/204/205, SP 800-52 Rev. 2; table ${FIPS_TABLE_VERSION}). ` +
      `It does NOT establish that any algorithm runs in a CMVP-validated module: the ${approvedModuleUndetermined} approved instance(s) have CMVP module validation NOT YET DETERMINED. ` +
      'Dates marked "draft" come from NIST IR 8547 (initial public draft) and may change.',
  };
  return { fc, nonCompliantByAlgorithm };
};

const severityRank = (s: string): number => SEVERITY_WEIGHT[(s || 'high').toLowerCase()] ?? 3;
const worstSeverity = (a: string, b: string): string => (severityRank(a) >= severityRank(b) ? a : b);

/** Gather + compute the full roadmap report for a scope. */
export const buildRoadmapReport = async (scope: RoadmapScope): Promise<RoadmapReport> => {
  // SECURITY: EXACT tenant match (was `%tenant%` LIKE → a tenant whose slug is a substring
  // of another's would pull that tenant's assets/machines into this roadmap/report). No
  // per-tenant aliases: every tenant is matched by its own name.
  const tenantPred = (col: string) =>
    `WHERE (LOWER(COALESCE(${col}, '')) = LOWER($1))`;
  const where = scope.collective ? '' : tenantPred('tenant_name');
  const params: any[] = scope.collective ? [] : [scope.tenant];
  const mWhere = scope.collective ? '' : tenantPred('tenant_name');

  // Canonical posture counts. These MUST mirror the client predicates in
  // ui/src/components/CryptographicPostureCard.tsx so the live console and this
  // report feed the SAME shared scorer (lib/postureScore.ts) and never disagree:
  //   vulnerable = stored is_vulnerable verdict (authoritative — not re-guessed)
  //   pqc_ready  = ACTUAL post-quantum primitives (was "NOT is_vulnerable", which
  //               over-counted every AES/symmetric asset as "PQC/secure")
  //   hndl       = (vulnerable edge/transit) OR asymmetric key establishment
  //   config     = weak key / deprecated algorithm / compliance violation / high risk
  const PQC_RE = 'ml-?kem|kyber|ml-?dsa|dilithium|slh-?dsa|sphincs|lms|xmss|falcon|hybrid|x25519mlkem|sntrup';
  const totalsQ = await pool.query(
    `SELECT COUNT(*)::int AS assets,
            COUNT(*) FILTER (WHERE is_vulnerable)::int AS vulnerable,
            COUNT(*) FILTER (WHERE (COALESCE(algorithm,'') || ' ' || COALESCE(name,'')) ~* '${PQC_RE}')::int AS pqc_ready,
            COUNT(*) FILTER (WHERE
              ((COALESCE(name,'') || ' ' || COALESCE(path,'') || ' ' || COALESCE(type,'')) ~* 'tls|edge|ingress|lb|vpn|ipsec|wireguard|ssh|gateway|cert' AND is_vulnerable)
              OR algorithm ~* 'ecdh|dhe|rsa|dh|secp'
              OR type IN ('key_exchange','tls_endpoint')
            )::int AS hndl,
            COUNT(*) FILTER (WHERE
              (key_size < 2048 AND algorithm ~* 'rsa')
              OR (key_size < 256 AND algorithm ~* 'ec')
              OR algorithm ~* '3des|des|rc4|md5|sha1|sha-1|blowfish|cast5'
              OR (compliance_violations IS NOT NULL AND array_length(compliance_violations, 1) > 0)
              OR risk_level = 'high'
            )::int AS config_findings,
            COUNT(DISTINCT NULLIF(tenant_name, ''))::int AS tenants
     FROM assets ${where}`, params);
  const machinesQ = await pool.query(`SELECT COUNT(*)::int AS machines, COALESCE(ROUND(AVG(quantum_risk_score)),0)::int AS avg_risk FROM fleet_machines ${mWhere}`, params);

  // Rows grouped by algorithm for priority scoring (vulnerable only), with dominant source.
  const groupQ = await pool.query(
    `SELECT COALESCE(algorithm,'Unknown') AS algorithm,
            COUNT(*)::int AS count,
            MODE() WITHIN GROUP (ORDER BY COALESCE(source,'endpoint')) AS dominant_source,
            MODE() WITHIN GROUP (ORDER BY COALESCE(NULLIF(purpose,''),'unknown')) AS dominant_purpose,
            MIN(key_size) AS min_key_size,
            MODE() WITHIN GROUP (ORDER BY type) AS dominant_type,
            MODE() WITHIN GROUP (ORDER BY hash_algorithm) AS dominant_hash,
            (ARRAY_AGG(DISTINCT COALESCE(risk_level,'high')))::text[] AS risks
     FROM assets ${where}${where ? ' AND' : 'WHERE'} is_vulnerable
     GROUP BY algorithm ORDER BY count DESC LIMIT 40`, params);

  // Vulnerable assets grouped by crypto PURPOSE (P1 — "what is my crypto used FOR").
  const purposeQ = await pool.query(
    `SELECT COALESCE(NULLIF(purpose,''),'unknown') AS purpose, COUNT(*)::int AS count
     FROM assets ${where}${where ? ' AND' : 'WHERE'} is_vulnerable
     GROUP BY 1`, params);

  // FIPS algorithm compliance (CMVP/FIPS Stage 1) — ALL assets, not just quantum-vulnerable:
  // an AES-128 or SHA-1 instance can be non-compliant without being Shor-breakable.
  const fipsQ = await pool.query(
    `SELECT COALESCE(algorithm,'') AS algorithm, key_size, hash_algorithm,
            NULLIF(purpose,'') AS purpose, type, COUNT(*)::int AS count
     FROM assets ${where}
     GROUP BY 1, 2, 3, 4, 5`, params);
  // No LIMIT: a capped GROUP BY silently dropped tail groups from every count while the headline
  // still read "N of M" as if complete. The grouped result is bounded by distinct combinations.
  const { fc: fipsCompliance, nonCompliantByAlgorithm } = summarizeFipsComplianceIndexed(fipsQ.rows as FipsGroupRow[]);

  // Remediation families present (vulnerable).
  const t = totalsQ.rows[0] || {};
  const m = machinesQ.rows[0] || {};
  const assets = t.assets || 0;
  const vulnerable = t.vulnerable || 0;
  const pqcReadyCount = t.pqc_ready || 0;
  const hndlExposed = t.hndl || 0;
  const configFindings = t.config_findings || 0;
  const vulnPct = assets > 0 ? Math.round((vulnerable / assets) * 100) : 0;

  // ---- Canonical posture score + grade (shared with the live console) ----
  const postureCounts = { totalAssets: assets, quantumVuln: vulnerable, hndlExposed, configFindings, pqcReady: pqcReadyCount };
  const posture = scorePosture(postureCounts);
  const projection = projectPosture(postureCounts);

  // ---- Priorities (deterministic scoring) ----
  const scored = groupQ.rows.map((r: any) => {
    const fam = algoFamily(r.algorithm);
    const risks: string[] = r.risks || ['high'];
    const sev = risks.reduce((acc, x) => worstSeverity(acc, x), 'low');
    const src = r.dominant_source || 'endpoint';
    const exposureW = EXPOSURE_WEIGHT[src] ?? 1.0;
    const shorBreakable = ['RSA', 'ECDSA', 'ECDH', 'ECC', 'DH'].includes(fam);
    const shorMult = shorBreakable ? 1.25 : 1.0;
    const purpose = r.dominant_purpose || 'unknown';
    // HNDL purposes (key establishment / RSA key transport) are harvestable TODAY,
    // so they outrank an equally-breakable signing key of the same algorithm.
    const hndlMult = purposeMeta(purpose).urgency === 'immediate_hndl' ? 1.15 : 1.0;
    // Compliance-now: an algorithm already disallowed / non-FIPS is non-compliant TODAY,
    // independent of CRQC timing, so it outranks an equal quantum-only exposure. Judged on
    // the group's weakest instance (smallest key) — deterministic, from the one resolver.
    // Pass the asset type too, so a legacy NULL-purpose certificate is still judged as a signature
    // (keeps priorities consistent with the fipsCompliance rollup, which also passes type).
    const fips = fipsAlgorithmStatus({ algorithm: r.algorithm, key_size: r.min_key_size, hash_algorithm: r.dominant_hash, purpose, type: r.dominant_type });
    // Bump only by the SHARE of the group that is non-compliant: one RSA-1024 among 500 RSA-2048
    // must not inflate all 501 as if every key were disallowed.
    const nonCompliant = Math.min(r.count, nonCompliantByAlgorithm.get(r.algorithm) || 0);
    const fipsMult = 1 + 0.3 * (r.count > 0 ? nonCompliant / r.count : 0);
    const score = Math.round(r.count * severityRank(sev) * exposureW * shorMult * hndlMult * fipsMult);
    return { algorithm: r.algorithm, fam, count: r.count, sev, src, score, shorBreakable, purpose, fips, nonCompliant, minKeySize: r.min_key_size as number | null };
  }).filter(x => x.fam !== 'PQC' && x.fam !== 'AES'); // exclude already-safe primitives

  scored.sort((a, b) => b.score - a.score);
  const priorities: Priority[] = scored.slice(0, 8).map((x, i) => {
    const meta = purposeMeta(x.purpose);
    const purposeNote = x.purpose && x.purpose !== 'unknown' ? ` Purpose: ${meta.label.toLowerCase()} (${meta.urgencyLabel}).` : '';
    // The group is judged on its WEAKEST instance, so for multi-asset groups say exactly that
    // rather than implying every asset in the group is non-compliant.
    // The group is judged on its WEAKEST instance; say how many instances that actually covers
    // rather than implying every asset in the group fails.
    const weakestKey = x.minKeySize && !/\d{3,}/.test(x.algorithm) ? `${x.algorithm}-${x.minKeySize}` : '';
    const verb = x.fips.status === 'disallowed' ? 'disallowed' : 'not FIPS-approved';
    const fipsNote = x.fips.status === 'disallowed' || x.fips.status === 'non_fips'
      ? (x.count > 1 && x.nonCompliant
          ? ` FIPS: ${x.nonCompliant} of ${x.count} instances are ${verb} under ${x.fips.standard}${weakestKey ? ` (weakest: ${weakestKey})` : ''} — non-compliant today.`
          : x.count > 1
            ? ` FIPS: the weakest instance${weakestKey ? ` (${weakestKey})` : ''} is ${verb} under ${x.fips.standard} — non-compliant today.`
            : ` FIPS: ${verb} under ${x.fips.standard} — non-compliant today.`)
      : x.fips.status === 'acceptable' && x.fips.disallowedAfter
        ? ` FIPS: approved until ${x.fips.disallowedAfter}${x.fips.draft ? ' (NIST IR 8547 draft)' : ''}.` : '';
    return {
      rank: i + 1,
      title: x.algorithm,
      algorithm: x.algorithm,
      count: x.count,
      severity: (['critical', 'high', 'medium', 'low'].includes(x.sev.toLowerCase()) ? x.sev.toLowerCase() : 'high') as Priority['severity'],
      exposure: SOURCE_LABEL[x.src] || 'assets',
      score: x.score,
      rationale: `${x.count} ${x.algorithm} asset${x.count === 1 ? '' : 's'} on ${SOURCE_LABEL[x.src] || 'assets'}${x.shorBreakable ? ', breakable by Shor’s algorithm on a CRQC (Harvest-Now-Decrypt-Later risk today)' : ''}.${purposeNote}${fipsNote}`,
      purpose: x.purpose,
      fipsStatus: x.fips.status,
      purposeLabel: meta.label,
      // Per-exposure "what breaks" size analysis (deterministic; no topology needed).
      sizeImpact: assessSizeImpact({ algorithm: x.algorithm, purpose: (x.purpose || 'unknown') as CryptoPurpose }),
    };
  });

  // ---- Purpose breakdown (vulnerable), ordered immediate-HNDL first ----
  const purposeBreakdown: PurposeBreakdown[] = purposeQ.rows
    .map((r: any) => {
      const meta = purposeMeta(r.purpose);
      return { purpose: r.purpose, label: meta.label, count: r.count, urgency: meta.urgency, urgencyLabel: meta.urgencyLabel, standard: meta.standard };
    })
    .sort((a, b) => URGENCY_RANK[a.urgency] - URGENCY_RANK[b.urgency] || b.count - a.count);

  // ---- Migration friction / "what breaks" size impact (P2) ----
  const pCount = (ps: string[]) => purposeBreakdown.filter(p => ps.includes(p.purpose)).reduce((n, p) => n + p.count, 0);
  const signingAssets = pCount(['tls_certificate', 'code_or_data_signing', 'ca_trust_anchor', 'ssh_authentication']);
  const kexAssets = pCount(['key_establishment', 'rsa_key_transport']);
  const firmwareOrRootAssets = pCount(['code_or_data_signing', 'ca_trust_anchor']);
  const frictionParts: string[] = [];
  if (signingAssets) frictionParts.push(`${signingAssets} signature-bearing asset(s) move to ML-DSA (~50× an Ed25519 / ~13× an RSA-2048 signature)`);
  if (kexAssets) frictionParts.push(`${kexAssets} key-establishment asset(s) move to ML-KEM (~35× an X25519 key share)`);
  const migrationFriction: MigrationFriction = {
    signingAssets, kexAssets, firmwareOrRootAssets,
    headline: frictionParts.length
      ? `Post-quantum objects are far larger: ${frictionParts.join('; ')}.`
      : 'No size-sensitive classical crypto detected.',
    detail: firmwareOrRootAssets
      ? `${firmwareOrRootAssets} code-signing / root-of-trust key(s) are the hardest: SLH-DSA firmware signatures are ≈7.9 KB, so systems with fixed secure-boot signature slots or smartcard/HSM storage may need header re-layout or hardware changes — not a config switch. Larger ML-KEM/ML-DSA objects can also stress TLS cert chains, QUIC anti-amplification and IKEv2/MTU fragmentation on constrained paths.`
      : (signingAssets || kexAssets)
        ? 'Larger ML-KEM/ML-DSA objects can stress TLS certificate chains, QUIC anti-amplification limits and IKEv2/MTU fragmentation on constrained paths; verify per-system before rollout.'
        : 'No material size-impact risk identified from the current inventory.',
  };

  // ---- Firmware / root-of-trust readiness — INFERRED (axis #4 interim) ----
  // We do not yet measure real firmware roots (Secure Boot / TPM EK / silicon
  // RoT) — that is #4 Phase 0, agent-gated. Surface what the signing/CA
  // inventory already implies, flagged explicitly as inference, never a scan.
  const firmwareRootInference = buildFirmwareRootInference(
    pCount(['code_or_data_signing']),
    pCount(['ca_trust_anchor'])
  );

  // ---- Remediation (families actually present) ----
  const famsPresent = Array.from(new Set(scored.map(x => x.fam)));
  const remediation: Remediation[] = famsPresent
    .map(f => REMEDIATION_BY_FAMILY[f])
    .filter((r): r is Remediation => !!r);
  if (remediation.length === 0 && vulnerable > 0) {
    remediation.push(REMEDIATION_BY_FAMILY.RSA);
  }

  // ---- Migration roadmap (CNSA 2.0 / OMB M-23-02) populated with counts ----
  const rsaEcc = scored.filter(x => ['RSA', 'ECDSA', 'ECDH', 'ECC', 'DH'].includes(x.fam)).reduce((n, x) => n + x.count, 0);
  const tlsLegacy = scored.filter(x => x.fam === 'TLS_LEGACY').reduce((n, x) => n + x.count, 0);
  const weakHash = scored.filter(x => ['MD5', 'SHA1', '3DES'].includes(x.fam)).reduce((n, x) => n + x.count, 0);
  // Phase windows are RELATIVE to the report's generation date — Phase 1 begins the
  // month after generation (expressed at year granularity for the roadmap timeline),
  // while the later phases stay anchored to the fixed CNSA 2.0 federal deadlines
  // (software/firmware signing ~2030, full deprecation ~2033). If the report is
  // generated late, the earlier phases compress toward those deadlines rather than
  // sliding past them.
  const now = new Date(); // single generation timestamp: roadmap base date and the stamped generatedAt stay consistent
  const CNSA_SIGNING_DEADLINE = 2030; // CNSA 2.0 exclusive PQC for software/firmware signing
  const CNSA_FULL_DEADLINE = 2033; // CNSA 2.0 full deprecation of classical algorithms
  const startYear = new Date(now.getFullYear(), now.getMonth() + 1, 1).getFullYear(); // year containing the month after generation
  const clampYear = (y: number) => Math.min(Math.max(y, startYear), CNSA_FULL_DEADLINE);
  // Distribute Phases 1–3 proportionally across the span from the start year to the
  // signing deadline so the earlier phases compress evenly (rather than collapsing)
  // when the report is generated close to the deadline; Phase 3 always lands on it.
  const signSpan = Math.max(CNSA_SIGNING_DEADLINE - startYear, 0);
  const p1End = clampYear(startYear + Math.max(1, Math.round(signSpan / 3)));
  const p2End = clampYear(Math.max(p1End, startYear + Math.max(2, Math.round((signSpan * 2) / 3))));
  const p3End = clampYear(Math.max(p2End, CNSA_SIGNING_DEADLINE));
  const roadmap: RoadmapPhase[] = [
    { phase: 'Phase 1 — Discovery & CBOM', window: `${startYear}–${p1End}`, mandate: 'OMB M-23-02 (annual CBOM)', status: 'In progress', actions: [`Baseline cryptographic inventory in place: ${assets} assets across ${m.machines || 0} endpoints — maintain continuous CBOM from here.`, `${vulnerable} quantum-vulnerable assets identified (${vulnPct}%) and tracked for migration.`] },
    { phase: 'Phase 2 — Crypto-agility & hybrid TLS', window: `${p1End}–${p2End}`, mandate: 'NSA CNSA 2.0 (begin transition)', status: 'Planned', actions: [tlsLegacy ? `Enforce TLS 1.3 + hybrid X25519MLKEM768 on ${tlsLegacy} legacy-TLS asset(s).` : 'Enable hybrid X25519MLKEM768 on all TLS 1.3 ingress.', 'Deploy the QuarkShield hybrid TLS proxy in front of backends that cannot be upgraded.', weakHash ? `Retire ${weakHash} weak symmetric/hash primitive(s) (3DES/MD5/SHA-1).` : 'Confirm all symmetric crypto is AES-256.'] },
    { phase: 'Phase 3 — Signing, firmware & PKI', window: `${p2End}–${p3End}`, mandate: 'CNSA 2.0 (software/firmware signing)', status: 'Planned', actions: [`Migrate ${rsaEcc} RSA/ECC key(s) to ML-KEM (FIPS 203) and ML-DSA (FIPS 204).`, 'Adopt SLH-DSA / LMS-XMSS for firmware and roots of trust.', 'Re-issue enterprise PKI and vault-held keys as composite/hybrid certificates.'] },
    { phase: 'Phase 4 — Full deprecation', window: `by ${CNSA_FULL_DEADLINE}`, mandate: 'CNSA 2.0 (100% PQC)', status: 'Planned', actions: ['Remove all classical RSA/ECC key exchange and signatures.', 'Continuous CBOM attestation to prove and maintain PQC posture.'] },
  ];

  // ---- Mosca verdict ----
  // Migration time (Y) is longer than a config change when firmware/root keys are in scope.
  const frictionClause = vulnPct > 0 && firmwareOrRootAssets
    ? ` Migration time (Y) is longer than it looks: ${firmwareOrRootAssets} code-signing / root-of-trust key(s) may need firmware or hardware changes to fit larger PQC signatures, not just a config switch.`
    : '';
  // Compliance-now overlay: algorithms already disallowed need action regardless of CRQC timing.
  const complianceClause = fipsCompliance.disallowedNow
    ? ` Independently of the quantum timeline, ${fipsCompliance.disallowedNow} algorithm instance(s) are already disallowed or non-FIPS under current NIST guidance — these are non-compliant today.`
    : '';
  const mosca = vulnPct > 0
    ? { verdict: 'ACTION REQUIRED', detail: `With ${vulnPct}% of assets quantum-vulnerable and multi-year migration timelines, data harvested today is at risk before migration completes (X + Y > Z). Begin Phase 2 now.${frictionClause}${complianceClause}` }
    : fipsCompliance.disallowedNow
      ? { verdict: 'ACTION REQUIRED', detail: `No quantum-vulnerable assets detected, but${complianceClause.replace(' Independently of the quantum timeline,', '')}` }
      : { verdict: 'ON TRACK', detail: 'No quantum-vulnerable assets detected in the current inventory. Maintain continuous CBOM attestation.' };

  // ---- Per-tenant breakdown (collective) ----
  let perTenant: TenantBreakdown[] = [];
  if (scope.collective) {
    const ptQ = await pool.query(
      `SELECT COALESCE(NULLIF(tenant_name,''),'(unassigned)') AS tenant,
              COUNT(*)::int AS assets,
              COUNT(*) FILTER (WHERE is_vulnerable)::int AS vulnerable,
              (ARRAY_AGG(algorithm ORDER BY (CASE WHEN is_vulnerable THEN 0 ELSE 1 END), key_size DESC NULLS LAST))[1] AS top_risk
       FROM assets GROUP BY 1 ORDER BY vulnerable DESC, assets DESC LIMIT 50`);
    perTenant = ptQ.rows.map((r: any) => ({
      tenant: r.tenant,
      assets: r.assets,
      vulnerable: r.vulnerable,
      vulnPct: r.assets > 0 ? Math.round((r.vulnerable / r.assets) * 100) : 0,
      topRisk: r.top_risk || '-',
    }));
  }

  return {
    scopeLabel: scope.collective ? 'All Tenants (Fleet)' : (scope.tenant || ''),
    collective: scope.collective,
    generatedAt: now.toISOString().replace('T', ' ').slice(0, 16) + ' UTC',
    reportId: `QS-PQCR-${(scope.collective ? 'FLEET' : (scope.tenant || 'T').toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 8))}-${now.toISOString().slice(0, 10).replace(/-/g, '')}`,
    riskGrade: posture.riskGrade,
    riskScore: posture.riskScore,
    gradeColor: posture.gradeColor,
    gradeDrivers: posture.drivers,
    gradeWeights: { shor: WEIGHTS.shor, hndl: WEIGHTS.hndl, config: WEIGHTS.config, pqc: WEIGHTS.pqc },
    targetGrade: TARGET_GRADE,
    projection,
    totals: { tenants: t.tenants || 0, machines: m.machines || 0, assets, vulnerable, pqcReady: pqcReadyCount, hndlExposed, configFindings, avgRisk: m.avg_risk || 0, vulnPct },
    mosca,
    priorities,
    remediation,
    roadmap,
    purposeBreakdown,
    migrationFriction,
    firmwareRootInference,
    fipsCompliance,
    perTenant,
    summary: '', // filled by generateNarrative()
  };
};

/**
 * Executive-summary narrative. Tries Gemini then Anthropic (keys from env or
 * tenant_settings); falls back to a deterministic template so the report always
 * has a professional summary even offline / without keys. Never invents numbers.
 */
export const generateNarrative = async (r: RoadmapReport, tenant?: string): Promise<string> => {
  const hndl = r.purposeBreakdown.filter(p => p.urgency === 'immediate_hndl').reduce((n, p) => n + p.count, 0);
  const sig = r.purposeBreakdown.filter(p => p.urgency === 'forgery_planned').reduce((n, p) => n + p.count, 0);
  const purposeFact = r.purposeBreakdown.length ? ` By purpose: ${hndl} key-establishment (immediate HNDL), ${sig} signature/trust (planned forgery risk).` : '';
  const fipsFact = r.fipsCompliance?.assessed
    ? ` FIPS algorithm approval: ${r.fipsCompliance.disallowedNow} of ${r.fipsCompliance.assessed} instances disallowed or non-FIPS today (CMVP module validation not yet assessed).`
    : '';
  const facts = `Scope: ${r.scopeLabel}. Assets: ${r.totals.assets}. Quantum-vulnerable: ${r.totals.vulnerable} (${r.totals.vulnPct}%). Endpoints: ${r.totals.machines}. Avg risk: ${r.totals.avgRisk}/100. Top priorities: ${r.priorities.slice(0, 3).map(p => p.title).join(', ') || 'none'}. Mosca verdict: ${r.mosca.verdict}.${purposeFact}${fipsFact}`;
  const template =
    `${r.scopeLabel} has ${r.totals.assets} catalogued cryptographic assets, of which ${r.totals.vulnerable} (${r.totals.vulnPct}%) are quantum-vulnerable classical primitives exposed to Harvest-Now-Decrypt-Later attacks. ` +
    `The highest-priority exposures are ${r.priorities.slice(0, 3).map(p => p.title).join(', ') || 'being assessed'}. ` +
    `Under NSA CNSA 2.0 and OMB M-23-02, migration to NIST FIPS 203 (ML-KEM) and FIPS 204 (ML-DSA) must begin now; the phased roadmap below sequences remediation from hybrid TLS through full classical deprecation by 2033. Verdict: ${r.mosca.verdict}.`;

  let geminiKey = (process.env.GEMINI_API_KEY || '').trim();
  let anthropicKey = (process.env.ANTHROPIC_API_KEY || '').trim();
  // SECURITY: only a concrete tenant may override the platform keys with its OWN BYO keys.
  // The previous query had no tenant filter/ORDER BY, so the last row won — a report could
  // be generated with another tenant's API key. Collective/fleet reports use env keys only.
  if (tenant) {
    try {
      const s = await pool.query(
        "SELECT key, value FROM tenant_settings WHERE LOWER(tenant_name) = LOWER($1) AND key IN ('gemini_api_key','anthropic_api_key')",
        [tenant]
      );
      for (const row of s.rows) {
        if (row.key === 'gemini_api_key' && row.value?.trim()) geminiKey = row.value.trim();
        if (row.key === 'anthropic_api_key' && row.value?.trim()) anthropicKey = row.value.trim();
      }
    } catch { /* ignore */ }
  }

  const system = 'You are a principal post-quantum cryptography advisor writing the executive summary of a board-level PQC readiness report. Write ONE concise, professional paragraph (90-140 words). Use ONLY the facts provided — do not invent numbers, asset names, or dates. Tone: executive, factual, urgent but measured. Do not use markdown headings or bullet points.';
  const user = `Write the executive summary paragraph using these facts and nothing else:\n${facts}`;

  // Gemini
  if (geminiKey) {
    try {
      const url = `https://generativelanguage.googleapis.com/v1beta/models/${process.env.GEMINI_MODEL || 'gemini-2.5-flash'}:generateContent?key=${geminiKey}`;
      const ctrl = new AbortController(); const to = setTimeout(() => ctrl.abort(), 20000);
      const res = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ contents: [{ role: 'user', parts: [{ text: system + '\n\n' + user }] }] }), signal: ctrl.signal });
      clearTimeout(to);
      if (res.ok) { const d: any = await res.json(); const txt = d?.candidates?.[0]?.content?.parts?.[0]?.text?.trim(); if (txt) return txt; }
    } catch { /* fall through */ }
  }
  // Anthropic
  if (anthropicKey) {
    try {
      const ctrl = new AbortController(); const to = setTimeout(() => ctrl.abort(), 20000);
      const res = await fetch('https://api.anthropic.com/v1/messages', { method: 'POST', headers: { 'Content-Type': 'application/json', 'x-api-key': anthropicKey, 'anthropic-version': '2023-06-01' }, body: JSON.stringify({ model: process.env.ANTHROPIC_MODEL || 'claude-sonnet-5', max_tokens: 400, system, messages: [{ role: 'user', content: user }] }), signal: ctrl.signal });
      clearTimeout(to);
      if (res.ok) { const d: any = await res.json(); const txt = d?.content?.[0]?.text?.trim(); if (txt) return txt; }
    } catch { /* fall through */ }
  }
  return template;
};
