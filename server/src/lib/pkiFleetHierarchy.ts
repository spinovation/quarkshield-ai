/**
 * Fleet-wide CA hierarchy + PQC migration blast radius (axis #2, Phase 1).
 * See docs/PKI_HIERARCHY_AND_CA_READINESS_DESIGN.md §5–§6.
 *
 * PURE (no DB, no I/O) so it is unit-testable and the honesty rules are provable:
 *   - A1 (lib/fipsAlgorithmStatus) is the ONLY grader. Each PkiCert arrives
 *     already graded (`a1Status`); this module links certs into a forest and
 *     rolls up — it never grades.
 *   - Every issued_by link records the rule that made it (AKI/SKI vs DN) and its
 *     confidence. DN-only matches are `medium`, never silently promoted.
 *   - Orphan CAs (no discovered parent, not self-signed) are surfaced as
 *     incomplete capture, never assumed to chain to a public root.
 *   - Blast-radius counts carry a scope note: coverage depends on what was
 *     discovered. No implied completeness.
 *
 * This is the data-source-agnostic core. Separate from lib/pkiHierarchy.ts,
 * which grades a single live probe chain (Phase 0); this builds the org forest
 * from many stored certs (probe + connector + git + agent trust-store).
 */
import { FipsStatus } from './fipsAlgorithmStatus';
import { SEVERITY } from './certSignature';
import { CaRole } from './pkiHierarchy';

/** One certificate row (already A1-graded upstream) fed to the builder. */
export interface PkiCert {
  id: string;
  fingerprint256?: string | null;
  subjectDn: string;
  issuerDn: string;
  subjectKeyId?: string | null;    // SKI (hex) — parent side of the AKI→SKI link
  authorityKeyId?: string | null;  // AKI (hex) — child side
  isCa: boolean;                   // basicConstraints cA
  isSelfSigned: boolean;
  a1Status: FipsStatus;            // from A1 — never recomputed here
  pqSignature: boolean;
  signatureLabel?: string | null;
  signingKeyBits?: number | null;
  notAfter?: string | null;        // ISO; the migration clock for blast radius
  hosts?: string[];                // distinct machine ids where this cert was sighted
  services?: string[];             // distinct serving endpoints
}

export type LinkRule = 'aki-ski' | 'dn' | 'none';
export type LinkConfidence = 'high' | 'medium' | 'low';

export interface PkiNode {
  id: string;
  subjectDn: string;
  issuerDn: string;
  role: CaRole;
  depth: number;                   // hops to its root (root = 0); orphan depth from itself
  parentId: string | null;
  childIds: string[];
  isCa: boolean;
  isSelfSigned: boolean;
  orphan: boolean;                 // CA/cert with no discovered parent and not self-signed
  a1Status: FipsStatus;
  pqSignature: boolean;
  signatureLabel: string | null;
  notAfter: string | null;
  linkRule: LinkRule;              // how this node linked to its parent
  linkConfidence: LinkConfidence;
  chainReadiness: FipsStatus;      // weakest GOVERNING signature leaf→root (anchor excluded)
}

export interface CaBlastRadius {
  caId: string;
  caSubject: string;
  a1Status: FipsStatus;
  pqSignature: boolean;
  directChildren: number;
  transitiveCerts: number;         // all descendants (intermediates + leaves)
  affectedHosts: number;           // distinct machines carrying a descendant
  affectedServices: number;
  earliestExpiry: string | null;   // min notAfter across descendants
  note: string;
}

export interface PkiReadiness {
  measured: boolean;
  totalCerts: number;
  roots: number;
  classicalRoots: number;          // roots whose signature is not PQ (Shor-forgeable)
  orphanCas: number;
  byStatus: Record<string, number>;
  worstStatus: FipsStatus;
  weakestLinkSummary: string;
}

export interface PkiForest {
  measured: boolean;
  nodes: PkiNode[];                // all certs, root-most first
  rootIds: string[];
  blastRadius: CaBlastRadius[];    // per CA, worst status first
  readiness: PkiReadiness;
  scopeNote: string;
}

const sev = (s: FipsStatus) => SEVERITY[s] ?? 0;
const worseOf = (a: FipsStatus, b: FipsStatus): FipsStatus => (sev(a) >= sev(b) ? a : b);

const roleOf = (c: PkiCert): CaRole => {
  if (!c.isCa) return 'leaf';
  return c.isSelfSigned ? 'root' : 'intermediate';
};

/** Find a cert's issuer among the set. Strongest signal first; records the rule. */
const findParent = (
  c: PkiCert,
  bySki: Map<string, PkiCert[]>,
  bySubjectDn: Map<string, PkiCert[]>,
): { parent: PkiCert | null; rule: LinkRule; confidence: LinkConfidence } => {
  if (c.isSelfSigned) return { parent: null, rule: 'none', confidence: 'high' };

  // 1) AKI → SKI (RFC 5280 intended path) — high.
  if (c.authorityKeyId) {
    const cands = (bySki.get(c.authorityKeyId) || []).filter(p => p.id !== c.id);
    if (cands.length) return { parent: cands[0], rule: 'aki-ski', confidence: 'high' };
  }
  // 2) Issuer DN → Subject DN exact — medium (DN collisions can't be disambiguated
  //    without signature verification, which is Phase 3).
  const dnCands = (bySubjectDn.get(c.issuerDn) || []).filter(p => p.id !== c.id && p.isCa);
  if (dnCands.length) return { parent: dnCands[0], rule: 'dn', confidence: 'medium' };

  return { parent: null, rule: 'none', confidence: 'low' };
};

export const buildPkiForest = (certs: PkiCert[] | null | undefined): PkiForest => {
  const EMPTY_READINESS: PkiReadiness = {
    measured: false, totalCerts: 0, roots: 0, classicalRoots: 0, orphanCas: 0,
    byStatus: {}, worstStatus: 'unknown', weakestLinkSummary: 'No certificates discovered.',
  };
  if (!certs || certs.length === 0) {
    return {
      measured: false, nodes: [], rootIds: [], blastRadius: [], readiness: EMPTY_READINESS,
      scopeNote: 'No certificates in scope. The fleet CA hierarchy is built from probe, connector, git and (Phase 1) agent trust-store findings.',
    };
  }

  const byId = new Map<string, PkiCert>();
  const bySki = new Map<string, PkiCert[]>();
  const bySubjectDn = new Map<string, PkiCert[]>();
  for (const c of certs) {
    byId.set(c.id, c);
    if (c.subjectKeyId) { const a = bySki.get(c.subjectKeyId) || []; a.push(c); bySki.set(c.subjectKeyId, a); }
    const a = bySubjectDn.get(c.subjectDn) || []; a.push(c); bySubjectDn.set(c.subjectDn, a);
  }

  // Link every cert to its parent.
  const parentOf = new Map<string, string | null>();
  const linkMeta = new Map<string, { rule: LinkRule; confidence: LinkConfidence }>();
  const childrenOf = new Map<string, string[]>();
  for (const c of certs) {
    const { parent, rule, confidence } = findParent(c, bySki, bySubjectDn);
    parentOf.set(c.id, parent ? parent.id : null);
    linkMeta.set(c.id, { rule, confidence });
    if (parent) {
      const ch = childrenOf.get(parent.id) || []; ch.push(c.id); childrenOf.set(parent.id, ch);
    }
  }

  // Depth (hops to root), cycle-guarded.
  const depthOf = (id: string): number => {
    let d = 0; let cur = parentOf.get(id) ?? null;
    const seen = new Set<string>([id]);
    while (cur && !seen.has(cur)) { d++; seen.add(cur); cur = parentOf.get(cur) ?? null; }
    return d;
  };

  // Chain readiness per cert = weakest GOVERNING signature from this cert up to
  // (but excluding) the self-signed root anchor — the same anchor-exclusion rule
  // as lib/pkiHierarchy / summarizeChainSignatures, so verdicts stay coherent.
  const chainReadinessOf = (id: string): FipsStatus => {
    let worst: FipsStatus = 'pq_approved';
    let cur: string | null = id;
    const seen = new Set<string>();
    while (cur && !seen.has(cur)) {
      seen.add(cur);
      const c = byId.get(cur)!;
      const isAnchor = c.isSelfSigned && (childrenOf.get(c.id)?.length ?? 0) > 0;
      if (!isAnchor) worst = worseOf(worst, c.a1Status);
      cur = parentOf.get(cur) ?? null;
    }
    return worst;
  };

  const nodes: PkiNode[] = certs.map(c => {
    const parentId = parentOf.get(c.id) ?? null;
    const meta = linkMeta.get(c.id)!;
    return {
      id: c.id, subjectDn: c.subjectDn, issuerDn: c.issuerDn,
      role: roleOf(c),
      depth: depthOf(c.id),
      parentId,
      childIds: childrenOf.get(c.id) || [],
      isCa: c.isCa, isSelfSigned: c.isSelfSigned,
      orphan: !parentId && !c.isSelfSigned,
      a1Status: c.a1Status, pqSignature: c.pqSignature,
      signatureLabel: c.signatureLabel ?? null,
      notAfter: c.notAfter ?? null,
      linkRule: meta.rule, linkConfidence: meta.confidence,
      chainReadiness: chainReadinessOf(c.id),
    };
  });
  nodes.sort((a, b) => a.depth - b.depth || a.subjectDn.localeCompare(b.subjectDn));

  // Blast radius per CA: walk descendants.
  const descendantsOf = (id: string): string[] => {
    const out: string[] = []; const stack = [...(childrenOf.get(id) || [])]; const seen = new Set<string>();
    while (stack.length) {
      const n = stack.pop()!; if (seen.has(n)) continue; seen.add(n); out.push(n);
      for (const ch of childrenOf.get(n) || []) if (!seen.has(ch)) stack.push(ch);
    }
    return out;
  };
  const minExpiry = (a: string | null, b: string | null): string | null =>
    !a ? b : !b ? a : (a < b ? a : b);

  const blastRadius: CaBlastRadius[] = certs.filter(c => c.isCa).map(ca => {
    const desc = descendantsOf(ca.id);
    const hosts = new Set<string>(); const services = new Set<string>(); let earliest: string | null = null;
    for (const dId of desc) {
      const d = byId.get(dId)!;
      (d.hosts || []).forEach(h => hosts.add(h));
      (d.services || []).forEach(s => services.add(s));
      earliest = minExpiry(earliest, d.notAfter ?? null);
    }
    return {
      caId: ca.id, caSubject: ca.subjectDn, a1Status: ca.a1Status, pqSignature: ca.pqSignature,
      directChildren: (childrenOf.get(ca.id) || []).length,
      transitiveCerts: desc.length,
      affectedHosts: hosts.size,
      affectedServices: services.size,
      earliestExpiry: earliest,
      note: `Based on ${certs.length} discovered cert(s); coverage depends on probe/connector/agent capture and may be partial.`,
    };
  });
  blastRadius.sort((a, b) => sev(b.a1Status) - sev(a.a1Status) || b.transitiveCerts - a.transitiveCerts);

  // Readiness rollup.
  const byStatus: Record<string, number> = {};
  let worstStatus: FipsStatus = 'pq_approved';
  for (const c of certs) { byStatus[c.a1Status] = (byStatus[c.a1Status] || 0) + 1; worstStatus = worseOf(worstStatus, c.a1Status); }
  const roots = certs.filter(c => c.isCa && c.isSelfSigned);
  const classicalRoots = roots.filter(c => !c.pqSignature).length;
  const orphanCas = nodes.filter(n => n.isCa && n.orphan).length;
  const weakestLeaf = nodes.filter(n => n.role === 'leaf').reduce<FipsStatus>((w, n) => worseOf(w, n.chainReadiness), 'pq_approved');

  const readiness: PkiReadiness = {
    measured: true, totalCerts: certs.length, roots: roots.length, classicalRoots, orphanCas,
    byStatus, worstStatus,
    weakestLinkSummary: classicalRoots > 0
      ? `${classicalRoots} of ${roots.length} root CA(s) sign with a classical, Shor-forgeable algorithm; weakest governing leaf-chain status is ${weakestLeaf}.`
      : roots.length > 0
        ? `All ${roots.length} discovered root CA(s) use post-quantum signatures; weakest governing leaf-chain status is ${weakestLeaf}.`
        : `No self-signed root CA discovered in scope (capture may be partial).`,
  };

  return {
    measured: true,
    nodes,
    rootIds: nodes.filter(n => n.role === 'root').map(n => n.id),
    blastRadius,
    readiness,
    scopeNote: 'Hierarchy built by linking certificates (AKI→SKI, else issuer/subject DN) across all discovered sources. DN-only links are medium confidence; orphan CAs mean incomplete capture, not a public root. Signature status is from A1. Host/service blast-radius counts depend on discovery coverage.',
  };
};
