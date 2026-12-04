/**
 * PKI Phase 0 — structure the SINGLE certificate chain the TLS probe already
 * captures into a graded CA hierarchy (root → intermediate → leaf), and flag the
 * weakest signature link that governs the whole chain.
 *
 * This module adds STRUCTURE only. Every node's quantum/FIPS verdict is copied
 * verbatim from the A1-graded CertSignatureInfo produced by certSignature.ts —
 * no re-grading, one table (axis A1) still governs every signature verdict.
 *
 * Scope: one endpoint's presented chain. Fleet-wide CA hierarchy, persisted
 * issuance edges and cross-host migration blast radius are Phase 1 — see
 * docs/PKI_HIERARCHY_AND_CA_READINESS_DESIGN.md. The single-chain "dependents"
 * count below is labeled as such and must never be presented as fleet coverage.
 */
import { SignatureReadiness, CertSignatureInfo, SEVERITY } from './certSignature';
import { FipsStatus } from './fipsAlgorithmStatus';

export type CaRole = 'root' | 'intermediate' | 'leaf';

export interface PkiHierarchyNode extends CertSignatureInfo {
  role: CaRole;
  depth: number;             // 0 = root; increases toward the leaf
  isWeakestLink: boolean;    // the governing (worst, root-most) signature in this chain
  dependentsInChain: number; // certs BELOW this node in THIS chain (single-chain scope)
  trustAnchor: boolean;      // self-signed root in a multi-cert chain — its OWN signature is
                             // not verified in path validation, so it does not govern the verdict
}

export interface PkiHierarchy {
  measured: boolean;
  nodeCount: number;
  rootSubject: string | null;
  worstStatus: FipsStatus;
  weakestLinkDepth: number | null;
  nodes: PkiHierarchyNode[]; // ordered ROOT → leaf
  scopeNote: string;
}

const SCOPE_NOTE =
  'Hierarchy derived from the single chain presented by this endpoint. ' +
  'Fleet-wide CA hierarchy and cross-host migration blast radius require ' +
  'trust-store capture (Phase 1).';

/**
 * Turn a SignatureReadiness (chain ordered leaf → root) into a root → leaf
 * hierarchy with roles, depth, per-node in-chain dependents and the single
 * governing weakest link. Pure; never throws.
 */
export const buildChainHierarchy = (sig: SignatureReadiness | null | undefined): PkiHierarchy => {
  if (!sig || !sig.measured || !Array.isArray(sig.chain) || sig.chain.length === 0) {
    return {
      measured: false,
      nodeCount: 0,
      rootSubject: null,
      worstStatus: 'unknown',
      weakestLinkDepth: null,
      nodes: [],
      scopeNote: 'Signature chain could not be read from the presented certificate.',
    };
  }

  // certSignature walks leaf → root; a hierarchy reads root → leaf.
  const rootToLeaf: CertSignatureInfo[] = [...sig.chain].reverse();
  const n = rootToLeaf.length;

  const nodes: PkiHierarchyNode[] = rootToLeaf.map((c, depth) => {
    let role: CaRole;
    if (n === 1) {
      role = 'root';            // a lone self-signed cert is its own anchor
    } else if (depth === 0) {
      role = 'root';            // top-most discovered cert (expected self-signed)
    } else if (depth === n - 1) {
      role = 'leaf';
    } else {
      role = 'intermediate';
    }
    // A self-signed root in a multi-cert chain is a trust anchor: relying parties
    // trust it from the trust store, they do NOT verify its self-signature during
    // path validation. So its own signature must not govern the chain verdict.
    // (The root KEY's strength is already reflected in the intermediate it signs.)
    // A lone cert (n===1) is graded normally — it is the leaf.
    const trustAnchor = n > 1 && role === 'root' && c.selfSigned;
    return {
      ...c,
      role,
      depth,
      isWeakestLink: false,
      trustAnchor,
      dependentsInChain: n - 1 - depth, // everything below it toward the leaf
    };
  });

  // Governing nodes = everything path validation actually verifies (leaf +
  // intermediates). The trust anchor's self-signature is excluded.
  const governing = nodes.filter((node) => !node.trustAnchor);
  const scored = governing.length > 0 ? governing : nodes;

  // Weakest link = the ROOT-MOST governing node carrying the worst severity. A
  // weak CA outranks a weak leaf on a tie, because it is the larger problem.
  const maxSeverity = scored.reduce((m, node) => Math.max(m, SEVERITY[node.status]), 0);
  const weakest = scored.find((node) => SEVERITY[node.status] === maxSeverity);
  if (weakest) weakest.isWeakestLink = true;

  return {
    measured: true,
    nodeCount: n,
    rootSubject: nodes[0].subject,
    worstStatus: weakest ? weakest.status : sig.worstStatus,
    weakestLinkDepth: weakest ? weakest.depth : null,
    nodes,
    scopeNote: SCOPE_NOTE,
  };
};
