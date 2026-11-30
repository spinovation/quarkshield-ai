/**
 * CANONICAL cryptographic-posture scoring — SINGLE SOURCE OF TRUTH.
 *
 * This module is the one place that turns posture COUNTS into a 0–100 risk
 * score and an A+…F letter grade. It is shared, byte-for-byte, by:
 *   • the live console posture card  →  ui/src/lib/postureScore.ts
 *   • the PQC Executive Roadmap Report → server/src/lib/roadmapReport.ts
 *
 * The two copies MUST stay identical. If you change the weights, the bands,
 * or the projection logic here, copy the whole file to the other package in
 * the same change, or the dashboard and the report will disagree again.
 *
 * Definitions (both callers must feed these the SAME way):
 *   quantumVuln   = the stored `is_vulnerable` verdict (the agent/server's
 *                   explicit call) — NEVER a client-side regex re-guess.
 *   pqcReady      = assets whose algorithm is an ACTUAL post-quantum primitive
 *                   (ML-KEM/ML-DSA/SLH-DSA/Kyber/Dilithium/SPHINCS+/Falcon/
 *                   LMS/XMSS/hybrid) — NOT merely "everything not vulnerable".
 *   hndlExposed   = Harvest-Now-Decrypt-Later exposure (vulnerable edge/transit
 *                   + asymmetric key establishment).
 *   configFindings= weak keys / deprecated algorithms / compliance violations.
 */

export interface PostureCounts {
  totalAssets: number;
  quantumVuln: number;
  hndlExposed: number;
  configFindings: number;
  pqcReady: number;
}

export interface GradeDriver {
  key: 'shor' | 'hndl' | 'config' | 'pqc';
  label: string;
  points: number;   // contribution to the 0–100 risk score
  max: number;      // maximum this factor can contribute (its weight)
  ratio: number;    // 0–1 saturation of this factor
  detail: string;
}

export interface PostureGrade {
  riskScore: number;        // 0 (best) … 100 (worst)
  riskGrade: string;        // A+ … F
  gradeColor: string;
  drivers: GradeDriver[];
}

// Factor weights (sum = 100). Shor exposure and HNDL dominate because a
// quantum-vulnerable, harvestable asset is the actual threat the program exists
// to remove; config/compliance and PQC-adoption deficit refine the picture.
export const WEIGHTS = { shor: 35, hndl: 35, config: 15, pqc: 15 } as const;

// Letter bands on the 0–100 risk score (higher score = worse). Ordering is
// conventional: a "+" grade is BETTER than its plain letter (D+ beats D), so the
// scale is strictly monotonic with no inversion.
export const GRADE_BANDS: { max: number; grade: string; color: string }[] = [
  { max: 15,       grade: 'A+', color: '#4ade80' },
  { max: 25,       grade: 'A',  color: '#22c55e' },
  { max: 35,       grade: 'B+', color: '#38bdf8' },
  { max: 45,       grade: 'B',  color: '#06b6d4' },
  { max: 55,       grade: 'C+', color: '#eab308' },
  { max: 65,       grade: 'C',  color: '#f59e0b' },
  { max: 75,       grade: 'D+', color: '#fb923c' },
  { max: 85,       grade: 'D',  color: '#f97316' },
  { max: Infinity, grade: 'F',  color: '#ef4444' },
];

// "B or better" (the roadmap target) is any grade at or above B — i.e. a risk
// score strictly below the top of the B band.
export const TARGET_GRADE = 'B';
export const TARGET_MAX_SCORE = 45; // score < 45 ⇒ B or better

const clamp01 = (x: number) => Math.max(0, Math.min(1, x));
const clamp = (x: number, lo: number, hi: number) => Math.max(lo, Math.min(hi, x));

export function gradeForScore(score: number): { grade: string; color: string } {
  for (const b of GRADE_BANDS) if (score < b.max) return { grade: b.grade, color: b.color };
  return { grade: 'F', color: '#ef4444' };
}

/** Turn posture counts into a risk score, letter grade, and per-factor drivers. */
export function scorePosture(c: PostureCounts): PostureGrade {
  const total = Math.max(1, c.totalAssets);
  const shorRatio   = clamp01(c.quantumVuln / total);
  const hndlRatio   = clamp01(c.hndlExposed / total);
  // config is measured against an expected ~15% baseline: once ~15% of assets
  // have a config/compliance finding the factor is fully saturated.
  const configRatio = clamp01(c.configFindings / (total * 0.15));
  const pqcDeficit  = Math.max(0, 1 - c.pqcReady / total);

  const dShor   = shorRatio   * WEIGHTS.shor;
  const dHndl   = hndlRatio   * WEIGHTS.hndl;
  const dConfig = configRatio * WEIGHTS.config;
  const dPqc    = pqcDeficit  * WEIGHTS.pqc;

  const riskScore = c.totalAssets === 0
    ? 0
    : clamp(Math.round(dShor + dHndl + dConfig + dPqc), 5, 99);
  const { grade, color } = gradeForScore(riskScore);

  const drivers: GradeDriver[] = [
    { key: 'shor',   label: 'Quantum-vulnerable exposure', points: round1(dShor),   max: WEIGHTS.shor,   ratio: shorRatio,
      detail: `${c.quantumVuln} of ${c.totalAssets} assets (${pct(shorRatio)}) are Shor-breakable classical primitives.` },
    { key: 'hndl',   label: 'Harvest-Now-Decrypt-Later',   points: round1(dHndl),   max: WEIGHTS.hndl,   ratio: hndlRatio,
      detail: `${c.hndlExposed} assets (${pct(hndlRatio)}) carry edge/transit or key-establishment crypto harvestable today.` },
    { key: 'config', label: 'Configuration & compliance',  points: round1(dConfig), max: WEIGHTS.config, ratio: configRatio,
      detail: `${c.configFindings} findings (weak keys, deprecated algorithms, or policy violations); factor saturates at ~15% of assets.` },
    { key: 'pqc',    label: 'PQC adoption deficit',        points: round1(dPqc),    max: WEIGHTS.pqc,    ratio: pqcDeficit,
      detail: `${c.pqcReady} of ${c.totalAssets} assets (${pct(1 - pqcDeficit)}) are already post-quantum; ${pct(pqcDeficit)} still to migrate.` },
  ];

  return { riskScore, riskGrade: grade, gradeColor: color, drivers };
}

export interface PostureProjection {
  current: { score: number; grade: string };
  // Quick wins: clear every configuration / compliance finding, nothing else.
  afterConfigFix: { score: number; grade: string; cleared: number };
  // Full migration: every quantum-vulnerable asset moves to PQC, config cleared.
  afterFullMigration: { score: number; grade: string };
  // Smallest remediation that reaches B or better (migrate N vulnerable → PQC,
  // and clear config findings). null if already B or better.
  toTarget: { migrateVulnerable: number; clearConfig: number; score: number; grade: string } | null;
}

/**
 * Model remediation scenarios on the SAME scoring function so the projected
 * grades are consistent with the headline grade. Migrating `m` vulnerable
 * assets to PQC removes them from quantumVuln, shrinks HNDL proportionally, and
 * grows pqcReady by `m`.
 */
export function projectPosture(c: PostureCounts): PostureProjection {
  const base = scorePosture(c);

  const migrate = (m: number, clearConfig: boolean): PostureCounts => {
    const frac = c.quantumVuln > 0 ? (c.quantumVuln - m) / c.quantumVuln : 0;
    return {
      totalAssets: c.totalAssets,
      quantumVuln: Math.max(0, c.quantumVuln - m),
      hndlExposed: Math.max(0, Math.round(c.hndlExposed * frac)),
      configFindings: clearConfig ? 0 : c.configFindings,
      pqcReady: Math.min(c.totalAssets, c.pqcReady + m),
    };
  };

  const cfg = scorePosture(migrate(0, true));
  const full = scorePosture(migrate(c.quantumVuln, true));

  let toTarget: PostureProjection['toTarget'] = null;
  if (base.riskScore >= TARGET_MAX_SCORE) {
    for (let m = 0; m <= c.quantumVuln; m++) {
      const g = scorePosture(migrate(m, true));
      if (g.riskScore < TARGET_MAX_SCORE) {
        toTarget = { migrateVulnerable: m, clearConfig: c.configFindings, score: g.riskScore, grade: g.riskGrade };
        break;
      }
    }
    // Even full migration may not clear the bar if PQC deficit alone is high;
    // report the best achievable in that case.
    if (!toTarget) {
      toTarget = { migrateVulnerable: c.quantumVuln, clearConfig: c.configFindings, score: full.riskScore, grade: full.riskGrade };
    }
  }

  return {
    current: { score: base.riskScore, grade: base.riskGrade },
    afterConfigFix: { score: cfg.riskScore, grade: cfg.riskGrade, cleared: c.configFindings },
    afterFullMigration: { score: full.riskScore, grade: full.riskGrade },
    toTarget,
  };
}

function round1(x: number): number { return Math.round(x * 10) / 10; }
function pct(x: number): string { return `${Math.round(x * 100)}%`; }
