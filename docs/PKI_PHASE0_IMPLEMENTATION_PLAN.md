# PKI Phase 0 — Implementation Plan (probe-chain hierarchy)

**Scope:** Promote the single TLS chain the probe already captures into a graded
**CA hierarchy view**, with the weakest link highlighted. No DB table, no agent
change, no new endpoint. Pure reuse of #1 (`certSignature.ts`) plus structuring
+ a UI tree.

**Not in scope (deferred to Phase 1):** fleet-wide hierarchy, persistence,
cross-host blast radius, connector CAs. Phase 0's "dependents" count is explicitly
**single-chain scope** and labeled as such.

**Deliverable:** one PR, `feat/pki-phase0-chain-hierarchy`, off current `main`.

---

## What we already have (verified)

- `summarizeChainSignatures(peerCert)` → `SignatureReadiness { measured, worstStatus,
  pqSignature, leafSignatureAlgorithm, summary, chain: CertSignatureInfo[] }`.
  `chain` is ordered **leaf → root** (starts at `peerCert`, follows
  `issuerCertificate`). Each `CertSignatureInfo` has `subject, issuer,
  signatureAlgorithm, signingKeyBits, status (FipsStatus), statusLabel,
  pqSignature, selfSigned, rationale`.
- `adminController.probeEndpoint` already attaches `signatureReadiness` to the
  probe JSON on **both** paths (Go-prober via `fetchChainSignatures`, socket
  fallback via `summarizeChainSignatures`).
- UI `LandingPage.tsx` (~L246–262) consumes only `sig.leafSignatureAlgorithm` and
  renders a single certificate line. The full `chain` is discarded.

So Phase 0 adds (a) a pure structurer over `chain`, (b) an additive response
field, (c) a UI tree. Everything else stays.

---

## Step 1 — `server/src/lib/pkiHierarchy.ts` (new, pure)

```ts
import { SignatureReadiness, CertSignatureInfo } from './certSignature';
import { FipsStatus } from './fipsAlgorithmStatus';

export type CaRole = 'root' | 'intermediate' | 'leaf';

export interface PkiHierarchyNode extends CertSignatureInfo {
  role: CaRole;
  depth: number;             // 0 = root, increases toward the leaf
  isWeakestLink: boolean;    // the governing (worst, root-most) signature in this chain
  dependentsInChain: number; // certs BELOW this node in THIS chain (single-chain scope)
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

// Severity: must match certSignature's weakest-link ordering. Export the map from
// certSignature.ts and import it here (do NOT duplicate) so one table governs both.
```

**`buildChainHierarchy(sig: SignatureReadiness): PkiHierarchy`**

1. If `!sig.measured || sig.chain.length === 0` → return `{ measured:false,
   nodeCount:0, rootSubject:null, worstStatus:'unknown', weakestLinkDepth:null,
   nodes:[], scopeNote:'Signature chain could not be read.' }`.
2. Reverse `sig.chain` (leaf→root) into root→leaf order.
3. Assign `role` per node:
   - `nodeCount === 1` → single self-signed cert: role `root` (it is both anchor
     and leaf); `dependentsInChain = 0`.
   - index `0` → `root` (expected `selfSigned` true; if not, still treat the
     top-most discovered cert as the anchor and note it is not self-signed).
   - last index → `leaf`.
   - otherwise → `intermediate`.
4. `depth` = index in root→leaf order. `dependentsInChain = nodeCount - 1 - depth`.
5. `weakestLink`: the **root-most** node whose `status` has the maximum severity
   (CAs outrank leaves when severities tie — a weak CA is the bigger problem).
   Set `isWeakestLink` on exactly that one node; `weakestLinkDepth` = its depth.
6. `scopeNote`: `"Hierarchy derived from the single chain presented by this
   endpoint. Fleet-wide CA hierarchy and cross-host migration blast radius
   require trust-store capture (Phase 1)."`

**Reuse, do not re-grade:** every node's `status`/`pqSignature` is copied straight
from `CertSignatureInfo` (already A1-graded in #1). This module only adds
structure.

**Also:** in `certSignature.ts`, `export const SEVERITY` (the existing
`Record<FipsStatus, number>` map at ~L189) so `pkiHierarchy.ts` imports it instead
of redefining severity.

---

## Step 2 — wire into `adminController.probeEndpoint` (additive)

`import { buildChainHierarchy } from '../lib/pkiHierarchy';`

- **Go-prober path** (after `const sigReadiness = await sigPromise;`): add to the
  `res.json({...})` object:
  ```ts
  pkiHierarchy: sigReadiness ? buildChainHierarchy(sigReadiness) : undefined,
  ```
- **Socket-fallback path** (after `const sigReadiness = summarizeChainSignatures(...)`):
  ```ts
  pkiHierarchy: buildChainHierarchy(sigReadiness),
  ```

No change to `signatureReadiness` itself — `pkiHierarchy` is a new sibling field,
so nothing existing breaks and old clients ignore it.

---

## Step 3 — UI: render the hierarchy (`LandingPage.tsx`)

New small presentational component `ui/src/components/PkiChainView.tsx`:

- Props: `hierarchy: PkiHierarchy` (typed locally; mirror the server interface).
- Render a vertical tree, **root at top → leaf at bottom**, one row per node:
  - role chip (`ROOT` / `INTERMEDIATE` / `LEAF`),
  - `subject` (truncated), `signatureAlgorithm`, `statusLabel`,
  - A1 status badge reusing the existing probe color classes
    (`green` = `pq_approved`; `amber` = `acceptable`/`approved`; `red` =
    `restricted`/`disallowed`/`non_fips`; `grey` = `unknown`),
  - connector line/indent to show issuance (root signs intermediate signs leaf),
  - the `isWeakestLink` node outlined/badged **"weakest link — governs chain"**.
- Footer: `hierarchy.scopeNote` in muted text (honesty: single-chain scope).

In `LandingPage.tsx`:
- When `data.pkiHierarchy?.measured && data.pkiHierarchy.nodeCount > 1` → render
  `<PkiChainView hierarchy={data.pkiHierarchy} />` beneath the existing probe
  result lines.
- When `nodeCount <= 1` or not measured → keep the current single certificate
  line exactly as today (no regression for self-signed / unreadable chains).

---

## Step 4 — tests (`server/test/pkiHierarchy.test.ts`)

Construct `SignatureReadiness` inputs directly (reuse the DER fixtures and
`summarizeChainSignatures` from `certSignature.test.ts` to produce realistic
chains), assert:

1. **3-node chain** (RSA leaf ← RSA intermediate ← RSA root): roles
   `leaf/intermediate/root`; root `depth 0` / `dependentsInChain 2`; leaf
   `depth 2` / `dependentsInChain 0`; `nodeCount 3`.
2. **Weakest link**: chain where the root is RSA-1024 (restricted) and leaf is
   RSA-2048 (acceptable) → `isWeakestLink` on the **root**, `weakestLinkDepth 0`.
3. **Tie goes root-most**: all `acceptable` → `isWeakestLink` on the root.
4. **Single self-signed cert**: `nodeCount 1`, role `root`, `dependentsInChain 0`,
   no throw.
5. **Unmeasured** (`measured:false` input) → `measured:false`, empty `nodes`,
   never throws.
6. **PQ chain** (all ML-DSA): `worstStatus pq_approved`, weakest link still set
   (root), every node `pqSignature true`.

Runner (same as #1): `node --test -r ts-node/register test/pkiHierarchy.test.ts`.

---

## Step 5 — verify in the running app (before handing off)

1. `preview_start` the server + ui dev servers.
2. Probe a real host with a multi-cert chain (e.g. `cloudflare.com`,
   `microsoft.com`) via the probe UI.
3. Confirm: tree renders root→leaf, each node graded, weakest link highlighted,
   scope note shown. Screenshot for the user.
4. Probe a self-signed / unreachable target → confirm graceful single-line
   fallback (no crash, no empty tree).
5. `read_console_messages` clean; server `tsc --noEmit` and ui `tsc --noEmit &&
   vite build` both exit 0.

---

## Step 6 — ship discipline (unchanged)

- Branch `feat/pki-phase0-chain-hierarchy` off `main` (which now carries #29 +,
  once merged, #30).
- Open PR; **hand to the "Track QuarkShield PRs, merges & deploys" session**;
  **hold for the user's explicit go-ahead** — no merge, no deploy without it.
- Deploy is `rsync server/src + ui/src` (never `--delete` on
  `ui/public/downloads`) then `./deploy.sh` — the PR session executes it with user
  confirmation, from a clean `main` checkout (not a feature branch — the lesson
  from the #28/#29 rsync incident).

---

## Effort

~1–2 days. New: `pkiHierarchy.ts` (~80 lines), `PkiChainView.tsx` (~90 lines),
one test file, two 1-line controller additions, one `export` in `certSignature.ts`.

## Explicitly deferred to Phase 1

- `pki_certificates` + `pki_cert_sightings` tables and de-dup.
- Agent trust-store cert capture (the blocker).
- `issued_by` graph edge persisted into `threatGraph`.
- Cross-host / cross-service blast radius and the migration-clock
  (`earliest dependent expiry`) — the full differentiator.

See `docs/PKI_HIERARCHY_AND_CA_READINESS_DESIGN.md` for the complete design.
