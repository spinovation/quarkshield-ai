# Internal Signing Keys & Forgery-Impact — Design Spec

**Status:** Draft (not built). Part #3 of the 4-part differentiation track
(1 Signatures ✅ · 2 PKI (Phase 0 ✅ PR #31) · **3 Internal signing keys** ·
4 Firmware).

**Owner axis:** A1 (`lib/fipsAlgorithmStatus`) for grading; `threatGraph/
cryptoPurpose` for purpose; `threatGraph/blastRadius` for forgery impact.

---

## 1. Why this exists (the differentiation)

Axes #1 (TLS cert signatures) and #2 (CA hierarchy) cover the signatures that
authenticate *network sessions*. #3 covers the signing keys an organization uses
to **establish internal trust** — the keys that make it trust code, tokens,
commits, hosts and artifacts. These are a different and arguably more dangerous
quantum exposure:

- **"Harvest now, decrypt later" does not apply** to signatures (they are not
  secret). But **"forge later" does**: the day a cryptographically-relevant
  quantum computer (CRQC) exists, *every* classical signing key the org relies on
  can be impersonated by Shor — retroactively and going forward.
- **The blast radius is trust itself.** A forged **code-signing** key → malware
  the fleet installs as "signed by us". A forged **token/JWT/SAML** key → an
  attacker mints a valid session for any user (auth bypass, no password needed).
  A forged **SSH host/CA** key → undetectable host impersonation and lateral
  movement. A forged **git-signing** key → a poisoned commit that passes
  verification.
- **These keys are long-lived** — code-signing and identity roots live for years
  — so they must migrate *early*, well before TLS, which rotates every ~90 days.

No transport-layer scan produces a sentence like *"your IdP signs every login
token with RS256 (RSA-2048); a CRQC forges that key and mints a token for any
account."* That sentence is the product.

---

## 2. What exists today, and the precise gap

**Already discovered / reusable (verified):**

- `lib/fipsAlgorithmStatus` (**A1**) already treats `ssh_key`, `keystore`,
  `signature`, `certificate` as signature types and grades them (FIPS 204 ML-DSA /
  SP 800-208 LMS-XMSS as the PQ targets).
- `threatGraph/cryptoPurpose.classifyPurpose()` already infers purpose
  (`ssh_key`, signing, authentication, …) from asset type/name/text.
- KMS/PKI connectors already enumerate `asymmetric_key` assets with a `purpose`
  column — including real signing keys (e.g. a JWT-signing ECDSA-P256 key, a SAML
  signing cert, a code-signing template). `pkiConnectorController` persists
  `purpose` via `classifyPurpose`.
- The fleet agent already finds **SSH host keys** (graded FIPS 204) and git scans
  find **OpenSSH keys**.
- `threatGraph` has the edge kinds the forgery map needs: `deployed_from`
  (signing/provenance), `authenticates_via`, `ssh_to`, `trusts`; and
  `blastRadius.ts` already walks them.

**The gap #3 fills:** signing keys exist as scattered findings of many asset
types with a coarse `purpose` flag. There is **no consolidated signing-key
inventory**, **no signing-*role* taxonomy** (code vs token vs SSH vs git vs
artifact), and **no forgery-impact rollup** ("what could an attacker sign if this
key is broken"). A buyer cannot today answer "show me every key that can sign
something my systems trust, graded, worst-first." #3 builds exactly that view on
top of data QuarkShield already has, plus one new agentless probe (Phase 0).

---

## 3. Signing-role taxonomy

Every signing-capable asset is classified into exactly one **signing role** (the
new dimension), orthogonal to its asset type:

| Role | Examples | Forge → attacker can… |
|---|---|---|
| `code_signing` | Authenticode, Apple Developer ID, GPG package (RPM/DEB), JAR | ship malware trusted as first-party |
| `token_signing` | OIDC/JWT (JWKS), API token signers | mint a valid session/token for any identity |
| `federation_signing` | SAML IdP signing cert, OIDC id_token | impersonate the IdP, forge assertions |
| `artifact_signing` | cosign/Notary (containers), Sigstore, npm/PyPI/Maven | poison the software supply chain |
| `ssh_host` | SSH host keys | impersonate a server, MITM admin sessions |
| `ssh_user_or_ca` | SSH user keys, SSH CA (certificates) | authenticate as a user / mint host+user certs |
| `git_signing` | commit/tag GPG or SSH signing, gitsign | forge verified commit history |
| `provenance_signing` | SLSA / in-toto / CI pipeline signers | fake build provenance |
| `kms_sign_key` | any KMS/HSM key whose purpose is SIGN | role depends on what consumes it |

The role is derived (§6), stored, and drives both the UI grouping and the
forgery-impact copy.

---

## 4. Discovery sources

| Source | Signing keys it yields | Status |
|---|---|---|
| **Agentless JWKS/OIDC probe** (Phase 0, new) | token/federation signing keys at a public IdP/API | **new, this spec** |
| **KMS/PKI connectors** | `asymmetric_key` purpose=SIGN; code-signing templates; SAML certs | exists — add role classification |
| **Fleet agent** | SSH host/user keys, GPG keyrings, code-signing certs in stores, JAR/keystores | partial (SSH yes; GPG/codesign stores = agent extension) |
| **Git scan** | commit/tag signing config, committed signing keys | partial |
| **SBOM** | signing-related components (cosign, sigstore libs) | indirect |

---

## 5. Data model

No new table required for Phase 0. For the consolidated inventory, add one
**derived** column and one view:

- `assets.signing_role text` — nullable; set for signing-capable assets by the
  classifier in §6. Backfillable; `null` = not a signing key.
- **View / query** `signing_key_inventory`: every asset with a non-null
  `signing_role`, joined to its A1 status and its forgery blast radius, grouped by
  role. Tenant-scoped (`tenant_name` canonical lowercase; reads via
  `LOWER()`/`normTenant`).

Phase 0 (JWKS probe) is **stateless** — graded in the probe response, like #1/#2
Phase 0 — so it needs none of the above until Phase 1 persists fleet findings.

---

## 6. Classification (`lib/signingRole.ts`, pure)

```
classifySigningRole(a: { type; name; algorithm; purpose?; path?; description? })
  : { role: SigningRole | null; confidence: Confidence; rule_id: string }
```

- Builds on `classifyPurpose` — only assets whose purpose is signing/
  authentication are candidates; everything else returns `null` (not a signing
  key).
- Rules, strongest signal first, each recording the `rule_id` that fired:
  JWKS/`alg` claim → token/federation; `jwt`/`oidc` in name → token; `saml` →
  federation; `authenticode`/`developer id`/`codesign`/`gpg`+package → code;
  `cosign`/`notary`/`sigstore` → artifact; `ssh` + host → ssh_host, else
  ssh_user_or_ca; `.git`/commit/tag → git; `slsa`/`in-toto` → provenance; KMS key
  with purpose SIGN and no stronger signal → `kms_sign_key`.
- Grading stays in **A1** — `signingRole` only labels role, never re-grades (same
  discipline as #1/#2: one table governs every verdict).

---

## 7. Forgery blast radius (the differentiator)

Reuse `threatGraph/blastRadius.cryptoBlastRadius()` over the edges that signing
keys anchor:

- `code_signing` / `artifact_signing` → `deployed_from` edges: the hosts/services
  that install artifacts this key signs ("N hosts would trust forged binaries").
- `token_signing` / `federation_signing` → `authenticates_via` edges: the
  services that accept tokens this key signs ("M services would accept a forged
  session").
- `ssh_host` / `ssh_user_or_ca` → `ssh_to` edges.
- `git_signing` → repos whose verification trusts the key.

Per signing key, emit a **ForgeryImpact**: `role`, `a1_status`, `pq`,
`consumers` (count + list of what trusts it), `worst_case` (the role's forgery
sentence), and an honest `scopeNote` on coverage. This is the "what breaks if
this key is forged" view, the signing-side analogue of #2's CA blast radius.

---

## 8. Phase 0 — agentless JWKS / OIDC signing-key probe (implementable now)

Mirrors the #1/#2 Phase 0 pattern exactly: a network probe, no agent, no DB,
graded via A1, rendered in the probe terminal log.

**Flow** (`lib/jwksProbe.ts` + a probe branch in `adminController`):
1. Given a domain, GET `https://<domain>/.well-known/openid-configuration`
   (SSRF-guarded via the existing `resolvePublicHost`, same as the TLS probe).
2. Read `jwks_uri`; GET the JWKS. (Fallback: try `/.well-known/jwks.json`.)
3. For each key: map JWK → A1 input —
   - `kty:RSA` → RSA, `key_size` = bit length of modulus `n`;
   - `kty:EC` → ECDSA, `key_size` from `crv` (P-256→256, …);
   - `kty:OKP` `crv:Ed25519/Ed448` → EdDSA;
   - `alg` PQ values (ML-DSA, draft JOSE) → FIPS 204;
   - grade via `fipsAlgorithmStatus({ algorithm, key_size, purpose:'token_signing',
     type:'signature' })`.
4. Response `signingKeys: { measured, worstStatus, keys:[{kid, alg, status,
   pqSignature, …}], summary, scopeNote }`. Worst-first; `summary` is the
   buyer-facing forgery sentence.

**Honesty:** a JWKS read is *inference about the IdP's signing posture*, labeled
single-endpoint scope; it does not claim fleet coverage. Unreadable/absent JWKS →
honest `unknown`, never a false pass.

**Effort:** ~1 day — one new pure module (JWK→A1 map + grade), one probe branch,
reuse of SSRF guard + the terminal-log render pattern from #1/#2.

---

## 9. API

- `GET /api/signing/inventory` — all signing keys grouped by role, each with A1
  status + forgery-consumer count. Tenant-scoped; super-admin aggregate rules per
  the SBOM/support-access model.
- `GET /api/signing/key/:id/forgery-impact` — the ForgeryImpact (§7) + paged
  consumer list with the edge rule + confidence that included each.
- `POST /api/probe/jwks` (Phase 0) — the agentless JWKS probe (public,
  rate-limited like `/api/probe`).

---

## 10. UI

- **Phase 0:** render the probed IdP's signing keys in the probe terminal log,
  worst-first, each `kid`/`alg` badged by A1 status, with the forgery sentence and
  scope note (consistent with #1/#2 Phase 0 lines).
- **Signing Keys tab (Phase 1):** inventory grouped by role, each key badged,
  sorted worst-first; per-key drill-in shows the forgery blast radius ("would let
  an attacker sign X, trusted by N consumers").
- **Posture card line:** "K signing keys are Shor-forgeable, including C
  code-signing and T token-signing keys — forging any mints trust across your
  fleet." Feeds the unified A–F scorer (`posture-grading-unified`).

---

## 11. Honesty constraints (non-negotiable, same as #1/#2)

- **A1 is the only grader.** `signingRole` labels; it never re-grades.
- **Never invent a consumer edge.** Each forgery-impact inclusion records its rule
  + confidence; low-confidence (name-only) matches are labeled, not promoted.
- **Probe is inference, scoped.** JWKS/OIDC reads describe a single endpoint's
  posture, with a scope note; no implied fleet completeness.
- **Unknown is honest.** Unreadable key material → `unknown`, never a false
  pass/fail.
- **Tenant isolation.** `tenant_name` canonical lowercase; aggregate-only for
  super-admin without support access.

---

## 12. Phasing

- **Phase 0 — agentless JWKS/OIDC probe (no agent, no DB):** grade a public IdP's
  signing keys live. Demonstrable immediately; proves the role+forgery model.
- **Phase 1 — consolidated inventory:** `classifySigningRole` + `signing_role`
  column + inventory view over existing fleet/connector/git findings. The real
  product; mostly server-side (data already lands today).
- **Phase 2 — agent breadth:** extend the agent to capture GPG keyrings,
  code-signing certs in OS/keychain stores, JAR/keystore signers (gated on an
  agent release — same pattern as #2 Phase 1).
- **Phase 3 — forgery blast radius at fleet scale:** wire `deployed_from` /
  `authenticates_via` / `ssh_to` edges into per-key ForgeryImpact.

---

## 13. Test plan

- **`signingRole` unit:** each role's representative fixtures classify correctly;
  non-signing assets return `null`; name-only matches are low confidence.
- **JWKS probe unit:** RS256 JWK → RSA/`acceptable`; ES256 → ECDSA/`acceptable`;
  EdDSA → graded; ML-DSA `alg` → `pq_approved`; malformed/absent JWKS → `unknown`,
  never throws; worst-first ordering.
- **A1 integration:** RSA-2048 token key → quantum-vulnerable; ML-DSA → PQ.
- **Forgery impact:** synthetic code-signing key + `deployed_from` edges → exact
  consumer count + scope note.
- **Tenant isolation:** two tenants' signing keys never cross.

---

## 14. Effort

- Phase 0: ~1 day (reuses A1 + SSRF guard + probe render).
- Phase 1: server-side inventory + classifier — moderate; data already exists.
- Phases 2–3: agent release + edge wiring.

---

*Related: `lib/fipsAlgorithmStatus.ts` (A1), `lib/threatGraph/cryptoPurpose.ts`
(purpose), `lib/threatGraph/blastRadius.ts` (impact walk),
`docs/PKI_HIERARCHY_AND_CA_READINESS_DESIGN.md` (parallel structure, #2),
`docs/CRYPTO_USAGE_DEPENDENCY_MAP_AND_IMPACT_ANALYSIS.md` (edge model).*
