# Firmware Roots of Trust & Boot-Chain PQC — Design Spec

**Status:** Part #4 (final) of the differentiation track
(1 Signatures ✅ live · 2 PKI Phase 0 ✅ live · 3 Internal signing keys Phase 0
✅ live · **4 Firmware**). The §10 zero-agent **interim is BUILT** (server/UI,
PR on hold) — it surfaces `roadmapReport`'s existing firmware/root inference
explicitly, labeled *inferred, not measured*. The measured Phase 0 (§5/§9,
agent-gated) is **not started**.

**Owner axis:** A1 (`lib/fipsAlgorithmStatus`) for grading; `lib/certSignature`
for the X.509 firmware certs; `lib/roadmapReport` already has the firmware/root
narrative hooks this feeds.

---

## 1. Why this is the hardest and most consequential axis

Axes #1–#3 cover signatures that authenticate sessions, CA hierarchies and
software/token signing. #4 covers the cryptographic roots of trust **below the
operating system** — the keys that verify firmware and the boot chain itself.
Their quantum exposure is categorically worse:

- **Longest-lived, often immutable.** Silicon-fused root-of-trust keys (Intel
  Boot Guard, AMD PSB) are burned into OTP fuses at manufacture and **cannot be
  rotated**. If their algorithm (RSA-2048/3072) is quantum-broken, that device's
  root of trust is **permanently forgeable** — there is no patch.
- **Below the OS → persistent, invisible compromise.** A forged Secure Boot or
  firmware-update signature yields a bootkit that survives OS reinstall and is
  invisible to every OS-level control. HNDL does not apply (signatures aren't
  secret) but **"forge later" is existential**: a CRQC forges one firmware
  signature → an undetectable, unremovable implant.
- **Migration lead time is measured in silicon, not config.** PQC-capable roots
  of trust must be *designed, fabbed and shipped*; you cannot `apt upgrade` a
  fused key. And PQC signatures are large — SLH-DSA is ≈7.9 KB — so fixed
  secure-boot signature slots may need **firmware/hardware re-layout**
  (`roadmapReport.ts` already warns about exactly this).

So the earliest-warning an org can get is an **inventory of which firmware roots
of trust are still classical**, per device, graded against the PQC standards
(SLH-DSA / LMS-XMSS for immutable roots, per CNSA 2.0). No competitor's
transport-layer or OS-level scan produces that.

---

## 2. What exists today, and the precise gap

**Already present / reusable (verified):**

- **A1** already grades signature-bearing types (`certificate`, `ca_root`,
  `signature`) — so UEFI Secure Boot (PK/KEK/db) and TPM EK certs, which are
  X.509, grade directly.
- **`lib/certSignature`** (`parseSignatureOid`) reads a signature algorithm from
  any cert DER the agent ships — reuse it for firmware certs.
- **`lib/roadmapReport`** already models firmware/immutable-root risk
  (`firmwareOrRootAssets`, SLH-DSA ≈7.9 KB sizing, "fixed secure-boot signature
  slots … hardware changes", a Phase-3 "Signing, firmware & PKI" migration band).
  **But it infers this from signing/CA assets — there is no real firmware
  inventory.** #4 replaces inference with measured firmware roots.

**The gap #4 fills:** the agent collects **nothing** firmware-related today (one
passing "TPM" mention in `recommender.go`). There is no record of a device's
Secure Boot keys, TPM endorsement key, firmware-update signing, or silicon root
of trust. #4 adds that collection (agent) + grading (server, reusing A1) + a
device-level boot-chain readiness view.

**No agentless Phase 0.** Firmware roots of trust are host-local — there is no
network endpoint to probe (unlike #1 TLS, #2 CA chains, #3 JWKS). So **#4's
Phase 0 is agent-based** and gated on an agent release. This is the key
structural difference from #1–#3 and must be stated plainly to the user.

---

## 3. Firmware root-of-trust taxonomy

| Root | What it is | Forge → attacker can… | Readable? |
|---|---|---|---|
| `secure_boot_pk` / `kek` / `db` | UEFI Secure Boot Platform Key, Key Exchange Keys, signature DB (X.509) | boot an unsigned/malicious bootloader | **Yes** — EFI vars / `mokutil` (Linux), `Confirm-SecureBootUEFI` + UEFI vars (Windows) |
| `tpm_ek` | TPM Endorsement Key certificate (X.509) | forge platform attestation / device identity | **Yes** — `tpm2_getekcertificate` (Linux), TPM WMI (Windows) |
| `firmware_update_signing` | BIOS/UEFI capsule, BMC/NIC/SSD firmware signing | get a malicious firmware update accepted | **Partial** — `fwupd`/LVFS metadata (Linux); vendor-attested otherwise |
| `silicon_rot` | Intel Boot Guard / AMD PSB fused key (immutable) | defeat the hardware root of trust permanently | **Partial / privileged** — chipsec, MSRs; often vendor-attested only |
| `idevid` | IEEE 802.1AR device identity cert, burned at manufacture | impersonate the device on the network | **Yes where present** — X.509, agent-readable |

Each discovered root carries a **mutability** flag (`rotatable` vs
`fused/immutable`) — the migration story is entirely different for a fused key.

---

## 4. Data model

Firmware roots are host assets, so they ride the existing `assets` table with:

- `type = 'firmware_root'`
- `purpose` → `code_or_data_signing` (feeds the existing `firmwareOrRootAssets`
  rollup) or a new `boot_or_attestation` bucket
- new columns (nullable, additive):
  - `firmware_role text` — one of the §3 roles
  - `mutability text` — `rotatable` | `fused` | `unknown`
  - `der bytea` — when the root is an X.509 cert (Secure Boot / TPM EK / IDevID)

For the X.509 roots, `signature_oid`/`signature_label`/`a1_status` reuse #1's
`certSignature` + A1 exactly. For non-cert roots (a fused RSA key profile read
from Boot Guard), the agent reports `algorithm`+`key_size` and A1 grades those.

No new table needed; the device boot-chain view is a query grouping
`firmware_root` assets by `machine_id`.

---

## 5. Agent collection (the Phase 0 work; agent-gated)

Per endpoint, read only what the OS exposes without extra privilege where
possible, and report honestly when a root is present-but-unreadable:

**Linux:**
- Secure Boot state + PK/KEK/db certs: `mokutil --sb-state`,
  `efi-readvar` / `/sys/firmware/efi/efivars`, parse the X.509 entries.
- TPM EK cert: `tpm2_getekcertificate` (tpm2-tools) → DER.
- Firmware update signing: `fwupdmgr get-devices`/LVFS (whether updates are
  signed and with what).

**Windows:**
- `Confirm-SecureBootUEFI`; UEFI vars via `Get-SecureBootUEFI PK/KEK/db`.
- TPM: `Get-Tpm`, EK cert via `Win32_Tpm` WMI.

**Always:** BIOS/UEFI vendor + version (SMBIOS) for context. Each root shipped
as a `firmware_root` asset with role, mutability, and (for certs) the DER.

**Honesty:** if Secure Boot is off, say so (that's itself a finding). If a root
exists but we cannot read its key material (fused Boot Guard on a locked
platform), report it `present, algorithm unknown` — never guess, never pass.

---

## 6. Grading & impact

- **Grade:** reuse A1. X.509 roots → `certSignature` → A1. Fused-key profiles →
  A1 on reported algorithm+size. SLH-DSA/LMS-XMSS → `pq_approved`;
  RSA-2048/3072/ECDSA → quantum-vulnerable.
- **Forge-impact per root** (reuse the §1 framing): what a forged signature at
  this root enables (bootkit / attestation forgery / firmware implant / device
  impersonation), plus the **mutability-aware migration note** — a `fused` root
  that is classical is flagged as *"cannot be remediated in software; tracks a
  hardware refresh."* This flows straight into `roadmapReport`'s existing
  firmware band and SLH-DSA sizing caveat, now driven by real assets.

---

## 7. API & UI

- `GET /api/firmware/roots` — per device: Secure Boot state, each root with role,
  algorithm, A1 status, mutability. Tenant-scoped; super-admin aggregate rules.
- **Device boot-chain readiness view:** a per-host card — Secure Boot on/off,
  PK/KEK/db graded, TPM EK graded, each root badged, immutable classical roots
  called out as "hardware-refresh" items.
- **Posture card line:** "N devices have a classical (Shor-forgeable) firmware
  root of trust; M are fused and cannot be migrated without hardware." Feeds the
  unified A–F scorer.

---

## 8. Honesty constraints (same discipline as #1–#3)

- **A1 is the only grader.** Firmware role labels; A1 grades.
- **Present-but-unreadable ≠ safe.** Report `unknown`, never a false pass.
- **Mutability is stated, not assumed.** Only mark `fused` when the platform
  actually reports it; otherwise `unknown`.
- **No silicon claims we can't back.** Where Boot Guard/PSB key material isn't
  readable, say "vendor-attested / not independently measured."
- **Tenant isolation** per the standard model.

---

## 9. Phasing

- **Phase 0 — Secure Boot + TPM EK inventory (agent-gated):** agent reads Secure
  Boot state + PK/KEK/db + TPM EK certs; server grades via A1; device boot-chain
  view. The X.509 roots reuse #1 entirely. **Requires an agent release** — no
  server-only shortcut, because firmware is host-local.
- **Phase 1 — firmware-update signing:** `fwupd`/LVFS + capsule-update signing
  posture.
- **Phase 2 — silicon root of trust:** Boot Guard / PSB profile where readable;
  vendor-attested otherwise, labeled as such.
- **Phase 3 — device identity:** IDevID (802.1AR) inventory.

---

## 10. Interim: surface what the platform already infers (no agent needed)

Because `roadmapReport` already counts `firmwareOrRootAssets` and carries the
SLH-DSA firmware caveat, a **zero-agent interim** is worth shipping first: make
that existing inference explicit in the UI/report ("X code-signing / root-of-
trust keys would need firmware/hardware changes to carry PQC signatures") and
mark it clearly as *inferred from signing/CA assets, not measured firmware* —
with #4 Phase 0 as the measured successor. This gives immediate buyer value and
sets up the agent work honestly. **This is the only part of #4 that can ship as a
server/UI-only PR;** everything measured needs the agent.

---

## 11. Test plan

- **A1/firmware grading unit:** RSA-2048 Secure Boot PK → quantum-vulnerable;
  SLH-DSA capsule signer → pq; present-but-unreadable → unknown.
- **Mutability:** fused classical root → flagged hardware-refresh, excluded from
  "software-remediable."
- **Secure Boot off:** reported as a finding, not a crash.
- **Tenant isolation.**

---

## 12. Effort

- **Interim (§10):** small, server/UI only — surfaces existing inference.
- **Phase 0:** agent collection (Linux + Windows firmware reads) + server grading
  + device view — the real lift, gated on an agent release.
- **Phases 1–3:** incremental agent breadth.

---

*Related: `lib/certSignature.ts` (#1, X.509 signature read), `lib/roadmapReport.ts`
(existing firmware/root narrative + SLH-DSA sizing), `docs/CMVP_AND_FIPS_COMPLIANCE_MAPPING.md`
(A1), `docs/PKI_HIERARCHY_AND_CA_READINESS_DESIGN.md` + `docs/INTERNAL_SIGNING_KEYS_DESIGN.md`
(parallel structure, #2/#3).*
