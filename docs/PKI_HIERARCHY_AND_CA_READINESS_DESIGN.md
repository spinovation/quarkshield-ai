# PKI Hierarchy & CA-Readiness — Design Spec

**Status:** Draft (not built). Part #2 of the 4-part differentiation track
(1 Signatures ✅ shipped · **2 PKI** · 3 Internal signing keys · 4 Firmware).

**Owner axis:** A1 (`lib/fipsAlgorithmStatus`) for grading; `lib/certSignature`
for signature-algorithm measurement; `lib/threatGraph/*` for edges and blast
radius.

---

## 1. Why this exists (the differentiation)

The Signatures axis (#1, shipped in PR #29/#30) answers *"what algorithm signed
THIS certificate, and is it quantum-safe?"* for a **single** TLS chain presented
by a single probed endpoint. It already walks that one chain for its weakest
signature (`summarizeChainSignatures`).

PKI (#2) raises that from one chain to the **organization's whole certificate
authority hierarchy**. The buyer-facing questions it answers that transport
encryption and single-chain probing cannot:

1. **What CAs does this organization actually trust and operate?** (roots,
   intermediates, issuing CAs — internal and public).
2. **Where in the hierarchy does quantum-vulnerability sit?** A post-quantum
   *leaf* is worthless if a classical intermediate or root signs it: the chain
   is only as strong as its weakest signature, and that weak link is almost
   always a CA, not the leaf.
3. **Blast radius of a CA migration:** *"If you re-key this root to ML-DSA-65,
   how many downstream certificates must be re-issued, on how many hosts, by
   when?"* This is the number that drives an actual PQC migration plan and
   budget — and no competitor's transport-layer scan produces it.

This is the axis the hyperscalers have **not** closed: hybrid ML-KEM key
exchange is now common, but the PKI that authenticates every one of those
sessions is still classical RSA/ECDSA top to bottom.

---

## 2. What exists today, and the precise gap

**Reusable, already built:**

- `lib/certSignature.ts` — `parseSignatureOid()` reads the `signatureAlgorithm`
  OID from a cert DER; `classifyCert()` grades a cert's signature through A1;
  `summarizeChainSignatures()` rolls a linked chain up to its weakest signature.
  (Built for #1; chain-walking and weakest-link logic transfer directly.)
- `lib/fipsAlgorithmStatus.ts` — axis A1 resolver (algorithm × key size → FIPS
  status: `pq_approved`/`approved`/`acceptable`/`restricted`/`disallowed`/…).
- `lib/threatGraph/blastRadius.ts` — `cryptoBlastRadius()`: reverse-dependency
  walk, "what breaks if I rotate this key". **Its own header documents the gap:**
  it deliberately does *not* yet emit the dedicated issuer edges
  (`secured_by` / `chains_to`) because those "still require agent cert-parsing"
  (`docs/CRYPTO_USAGE_DEPENDENCY_MAP_AND_IMPACT_ANALYSIS.md §7`).
- `lib/threatGraph/types.ts` — already models `SrcPkiConnector`, `SrcPkiAsset`,
  `SrcCryptoFinding`, and a `RelKind` union (`trusts`, `serves`, `deployed_from`,
  …). Adding issuance edges is an extension, not a rewrite.
- PKI/KMS connectors (`controllers/pkiConnectorController.ts`,
  `pkiConnectorConfig.ts`) — AWS, Azure, Vault, GCP KMS, AD CS (agent-based).

**The gap PKI fills:** QuarkShield discovers lots of certificates but has **no
issuer→subject hierarchy**. Certs are flat findings. We never link a leaf to the
intermediate that signed it, or that intermediate to its root; we never identify
which discovered certs are CAs; we never roll a CA's weakness down to its
dependents. The `chains_to` edge that `blastRadius.ts` wants does not exist yet.
**This spec builds that edge and everything that rides on it.**

---

## 3. CA / certificate discovery sources

The hierarchy is only as complete as its inputs. We assemble certs from every
source that already lands in the DB, each tagged with a provenance + confidence:

| Source | What it yields | DER/cert blob available? | Confidence |
|---|---|---|---|
| **Agent trust-store scan** | Root + intermediate CAs installed on each endpoint; machine-owned leaf certs | Yes (agent can ship the DER) — **agent change required** | high |
| **TLS active probe** (`adminController.probeEndpoint`) | Full presented chain for a probed host (`getPeerCertificate(true)`) | Yes (live) | high |
| **PKI connectors** (`pki_assets`) | ACM/PCA, Key Vault, Vault PKI, AD CS issued certs + CA certs | Provider-dependent; some expose PEM, some only metadata | high where DER present, else medium |
| **SBOM / git scans** | Embedded certs, pinned CAs in config/code | Sometimes | low–medium |

**Hard dependency:** issuer linking needs each cert's **DER (or AKI/SKI + DN)**,
not just `algorithm`/`key_size`. Today only the live probe reliably has it. So
**Phase 1 requires an agent change** to persist the trust-store cert blobs (or at
minimum `subject`, `issuer`, `authorityKeyId`, `subjectKeyId`, `serialNumber`,
`basicConstraints.cA`, and the `signatureAlgorithm` OID). This mirrors the agent
work the dependency-map doc §7 already flagged as the blocker for `chains_to`.

---

## 4. Data model

### 4.1 New table: `pki_certificates`
One row per distinct certificate (de-duplicated by `fingerprint256`), regardless
of how many endpoints/connectors surfaced it. Collapsing duplicates is the same
trust-store-collapse pattern the fleet already uses for public CA certs.

```
pki_certificates (
  id                 text primary key,           -- deterministic: 'cert:' || fingerprint256
  tenant_name        text not null,              -- canonical lowercase (see tenant-casing fix)
  fingerprint256     text not null,
  subject_dn         text not null,
  issuer_dn          text not null,
  subject_key_id     text,                        -- SKI (hex), for issuer linking
  authority_key_id   text,                        -- AKI (hex), for issuer linking
  serial_number      text,
  is_ca              boolean not null default false, -- basicConstraints cA
  path_len           integer,                     -- basicConstraints pathLenConstraint
  is_self_signed     boolean not null default false,
  signature_oid      text,                        -- raw signatureAlgorithm OID
  signature_label    text,                        -- labelForOid()
  signing_key_bits   integer,                     -- issuer key size (A1 input)
  not_before         timestamptz,
  not_after          timestamptz,
  a1_status          text,                        -- fipsAlgorithmStatus().status for the signature
  pq_signature       boolean not null default false,
  der                bytea,                        -- optional, when captured
  first_seen         timestamptz not null default now(),
  last_seen          timestamptz not null default now(),
  unique (tenant_name, fingerprint256)
)
```

### 4.2 New table: `pki_cert_sightings`
Where each cert was found (preserves the many-to-one without bloating the cert row).

```
pki_cert_sightings (
  cert_id        text references pki_certificates(id),
  source         text not null,                   -- 'trust_store'|'probe'|'connector'|'sbom'|'git'
  source_ref     text,                            -- machine_id / connector_id / probe target / repo
  role_at_source text,                             -- 'root'|'intermediate'|'leaf'|'trust_anchor'
  seen_at        timestamptz not null default now(),
  primary key (cert_id, source, source_ref)
)
```

### 4.3 New graph edge kind: `issued_by` (a.k.a. `chains_to`)
Add to `threatGraph/types.ts` `RelKind`. Direction: **subject → issuer**
(`from` = the signed cert, `to` = the CA that signed it). Carries the standard
edge fields the graph already requires: `kind`, `confidence`, `rule_id`,
`evidence`. This is the edge `blastRadius.ts` asked for.

---

## 5. Hierarchy builder (`lib/pkiHierarchy.ts`, pure)

Pure function over the loaded cert rows — no I/O, deterministic IDs, same shape
as the rest of `threatGraph/*`.

```
buildPkiHierarchy(certs: PkiCert[]): PkiGraph
```

**Issuer linking, strongest match first (record which rule fired as confidence):**

1. **AKI → SKI** (`authority_key_id` of child == `subject_key_id` of parent) —
   **high** confidence, the RFC 5280 intended path.
2. **Issuer DN → Subject DN** exact match, when key IDs are absent — **medium**.
3. **Signature verification** (optional, Phase 3): child's `signatureValue`
   verifies against parent's public key — promotes a match to **high** and is the
   only way to defeat DN collisions. Requires the public key, so gated on DER.

**Classification per node:** reuse `certSignature.classifyCert()` with the
issuer's `signing_key_bits` (the key that actually produced the signature). A
self-signed root signs with its own key — the same `selfSigned` logic #1 uses.

**Structural facts the builder emits per cert:** `role` (root = self-signed CA /
intermediate = CA with a parent / leaf = non-CA), `depth` (hops to its root),
`orphan` (CA with no discovered parent and not self-signed → incomplete capture,
flag honestly, never guess), `expired`/`expiring`.

**Roll-ups:**
- **Chain readiness** per leaf = weakest `a1_status` from leaf up to root
  (exactly `summarizeChainSignatures`' weakest-link rule, now over stored edges).
- **CA readiness** per CA = its own signature status.
- **Hierarchy readiness** per root = worst status anywhere in its subtree.

---

## 6. PQC migration blast radius (the differentiator)

For each **CA** node, compute its downstream dependents by walking `issued_by`
edges in reverse (child direction). Reuse the `cryptoBlastRadius` machinery and
`sizeImpact.ts` sizing; extend it to the new edge.

Per CA, emit:

```
CaBlastRadius {
  ca_id, ca_subject, a1_status, pq_signature,
  direct_children:   number,   // certs it directly signed
  transitive_certs:  number,   // all descendants (intermediates + leaves)
  affected_hosts:    number,   // distinct machines carrying a descendant (via sightings)
  affected_services: number,   // distinct serving endpoints (join threatGraph `serves`)
  earliest_expiry:   timestamptz, // the migration clock
  note: string                 // honest scope: "based on N discovered certs; capture may be partial"
}
```

This turns *"your root CA is RSA-2048"* into *"re-keying this root to ML-DSA-65
forces re-issue of 1,240 certs across 312 hosts and 47 services; earliest
dependent expires 2027-03-01."* That sentence is the product.

---

## 7. API

- `GET /api/pki/hierarchy` — the forest: roots → intermediates → leaves, each
  with role, depth, A1 status, pq_signature, expiry, orphan flag. Tenant-scoped,
  super-admin aggregate rules per the SBOM/support-access model.
- `GET /api/pki/ca/:id/blast-radius` — the `CaBlastRadius` above + the dependent
  list (paged), each dependent with the edge rule + confidence that included it.
- `GET /api/pki/readiness` — one-line rollup for the posture card: counts by
  A1 status, # classical roots, # orphan CAs, weakest-link summary. Feeds the
  unified A–F posture scorer (`posture-grading-unified`).

All reuse `requireTenantAccess`; no per-tenant special cases.

---

## 8. UI

- **PKI tab / "Certificate Authority Hierarchy":** collapsible tree (root →
  intermediate → leaf), each node badged by A1 status (reuse the Shor/Grover
  badge + grade colors). Orphans and expired shown honestly, not hidden.
- **CA inventory table:** subject, role, signature algo, A1 status, pq, #direct
  / #transitive dependents, earliest dependent expiry, blast-radius drill-in.
- **Per-leaf "why":** the walked chain with the weakest link highlighted — the
  multi-node version of #1's single-chain certificate line.
- **Posture card line:** "N classical CAs sign M% of your fleet's certificates —
  migrating them re-issues K certs."

---

## 9. Honesty constraints (non-negotiable, consistent with prior work)

- **Never invent an edge.** Every `issued_by` link records the rule that made it
  (AKI/SKI, DN, or signature-verified) and its confidence. DN-only matches are
  `medium` and labeled as such; they are not promoted silently.
- **Orphan CAs are surfaced, not guessed.** A CA with no discovered parent means
  *incomplete capture*, stated plainly — we do not assume a public root.
- **Blast-radius counts carry a scope note:** "based on N discovered certs;
  coverage depends on agent trust-store capture." No implied completeness.
- **Signature status comes from A1 only** — one table governs every verdict, same
  as #1. No parallel grading logic.
- **Tenant isolation:** `tenant_name` canonical lowercase; reads via
  `LOWER()`/`normTenant`; aggregate-only for super-admin without support access.

---

## 10. Phasing

- **Phase 0 — probe-only (no agent change):** build `pkiHierarchy` + the
  `issued_by` edge from the **live probe chain** we already capture, and render
  the hierarchy for a probed target. Ships value immediately, proves the model,
  zero agent dependency. (Essentially promoting #1's in-memory chain into the
  graph.)
- **Phase 1 — fleet trust-store (agent change):** agent persists trust-store
  cert metadata/DER → `pki_certificates` + sightings → org-wide hierarchy. This
  is the real product; gated on an agent release (same blocker as dependency-map
  §7's `chains_to`).
- **Phase 2 — connector CAs:** fold `pki_assets` (ACM/PCA, Key Vault, Vault PKI,
  AD CS) into the same forest.
- **Phase 3 — signature verification:** cryptographic parent-child verification
  to defeat DN collisions and raise confidence to high.

### 10.1 Build status (2026-12-06)

- **Phase 0 — SHIPPED + LIVE on prod** (PR #31, `lib/pkiHierarchy.ts`
  `buildChainHierarchy`): the live probe chain promoted to a graded root→leaf
  hierarchy.
- **Phase 1 — server + API + UI BUILT (on hold), ingestion still gated:**
  - Pure engine `lib/pkiFleetHierarchy.ts` `buildPkiForest` (PR #40): links
    stored certs into the org forest, per-CA blast radius, readiness rollup.
  - Schema `pki_certificates` + `pki_cert_sightings` (this increment).
  - Pure row mapper `lib/pkiCertRows.ts` (`rowsToPkiCerts`) — DB rows → graded
    `PkiCert[]`, distinct host/service aggregation, never grades.
  - Read endpoints `GET /api/pki/hierarchy`, `/api/pki/readiness`,
    `/api/pki/ca/:id/blast-radius` (`controllers/pkiHierarchyController.ts`),
    tenant-scoped exactly like the exec report / signing inventory.
  - UI `ui/src/components/PkiHierarchyView.tsx`, mounted as a **CA Hierarchy**
    CBOM sub-tab (sibling to Signing Keys), `?subtab=pki` deep-link.
  - **Agentless ingestion writer #1 — BUILT (this increment):** `POST
    /api/pki/probe { target }` (tenant-admin, SSRF-guarded, public endpoints
    only) opens one live TLS connection, reads the real chain, grades it via A1
    (`summarizeChainSignatures`), and upserts each cert into `pki_certificates` +
    `pki_cert_sightings` (`source='probe'`) for the caller's tenant. Pure mapper
    `lib/pkiProbeIngest.ts` `buildProbeCertRows` (8/8 tests) copies the A1 verdict
    — never grades. Id is tenant-unique (`cert:<tenant>:<fp>`) so two tenants
    probing the same public cert never collide. A "Probe a host" box in the CA
    Hierarchy tab triggers it and reloads. This is the first writer that lights
    up the endpoints with REAL data, zero agent.
  - **Why probe, not connector, first:** the connector sync
    (`pkiConnectorController`) currently writes hardcoded sample assets and its
    `raw_metadata` carries no subject/issuer DN or fingerprint, so it cannot feed
    a linkable hierarchy yet; the probe path has the full real chain.
  - **STILL GATED — remaining ingestion sources:** fold connector-discovered CA
    certs once connectors capture real cert metadata (design Phase 2); the
    endpoint **trust-store** source (true Phase 1) needs the agent to capture
    trust-store cert metadata/DER — agent-release-gated (same blocker as
    dependency-map §7 `chains_to`). AKI/SKI linking also depends on a writer
    capturing those extensions; a probe exposes none via Node's PeerCertificate,
    so the engine links probe certs by DN at `medium` confidence (never silently
    high) — correct within a single chain, and roots/intermediates merge across
    probed targets by DN.

---

## 11. Test plan

- **Unit (pure builder):** fixtures of DN/AKI/SKI-linked certs → correct
  hierarchy, depth, roles; orphan detection; weakest-link rollup; DN-collision
  produces `medium` not a false high. (Mirror `certSignature.test.ts` fixture
  style — real DER where possible.)
- **Blast radius:** synthetic root→2 intermediates→N leaves across M hosts →
  exact `transitive_certs`/`affected_hosts` counts; scope note present.
- **A1 integration:** RSA-2048 root → `acceptable`; ML-DSA root → `pq_approved`;
  unreadable signature → `unknown`, never a false pass.
- **Tenant isolation:** two tenants' certs never cross; mixed-case tenant names
  resolve to one forest.

---

## 12. Effort estimate (rough)

- Phase 0: ~1–2 days (reuses #1 almost entirely; new edge + tree UI).
- Phase 1: agent change (cert capture) + `pki_certificates` schema + builder over
  stored certs — the bulk of the work, gated on an agent release.
- Phases 2–3: incremental.

---

*Related: `docs/CRYPTO_USAGE_DEPENDENCY_MAP_AND_IMPACT_ANALYSIS.md` (the
`chains_to` gap this closes), `docs/CMVP_AND_FIPS_COMPLIANCE_MAPPING.md` (A1/A2
axes), `lib/certSignature.ts` (#1 Signatures, shipped).*
