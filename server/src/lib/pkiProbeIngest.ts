/**
 * Agentless PKI ingestion — turn ONE live TLS probe's certificate chain into
 * pki_certificates + pki_cert_sightings rows (axis #2, Phase 1 data source).
 *
 * This is the first writer for the fleet CA hierarchy that needs NO agent: it
 * reuses the exact chain the #1/#2 Phase-0 probe already reads (lib/certSignature
 * summarizeChainSignatures) and the raw Node PeerCertificate objects for the
 * structural fields (fingerprint, validity) that CertSignatureInfo does not
 * carry. The forest builder (lib/pkiFleetHierarchy) then links these across
 * every probed target.
 *
 * PURE (no TLS, no DB): the controller does the socket + the upsert; this only
 * reshapes. So the honesty rules are provable:
 *   - A1 (lib/fipsAlgorithmStatus, via summarizeChainSignatures) is the ONLY
 *     grader. a1Status/pqSignature/signatureLabel are copied from the already
 *     graded CertSignatureInfo — never recomputed here.
 *   - AKI/SKI are not exposed by Node's PeerCertificate without a DER parse, so
 *     they are left null and the forest links by DN (medium confidence). We do
 *     NOT fabricate key-id links.
 *   - is_ca is taken from the cert's own basicConstraints (`ca`) when Node
 *     exposes it, else derived from chain position (every issuer in a chain is a
 *     CA); the leaf is not a CA unless it is self-signed.
 */
import { ChainCert, CertSignatureInfo, SignatureReadiness } from './certSignature';
import { FipsStatus } from './fipsAlgorithmStatus';

/** Node PeerCertificate carries a couple of fields beyond the ChainCert subset. */
interface ProbeChainCert extends ChainCert {
  valid_to?: string;          // e.g. "Nov  7 00:00:00 2025 GMT"
  ca?: boolean;               // basicConstraints cA, when Node exposes it
}

/** One pki_certificates upsert payload + its sighting role (snake_case-free; the controller binds it). */
export interface ProbeCertRow {
  id: string;                 // 'cert:' || tenant || ':' || fingerprint — tenant-unique PK
  tenantName: string;
  fingerprint256: string;
  subjectDn: string;
  issuerDn: string;
  isCa: boolean;
  isSelfSigned: boolean;
  signatureLabel: string;
  signingKeyBits: number | null;
  notAfter: string | null;    // ISO
  a1Status: FipsStatus;
  pqSignature: boolean;
  roleAtSource: 'leaf' | 'intermediate' | 'root' | 'trust_anchor';
}

const normTenant = (t: string) => String(t || '').trim().toLowerCase();

/** "Nov  7 00:00:00 2025 GMT" -> ISO, or null when unparseable (never a guessed date). */
const toIso = (s: string | undefined): string | null => {
  if (!s) return null;
  const d = new Date(s);
  return isNaN(d.getTime()) ? null : d.toISOString();
};

/** Walk the raw peer chain leaf->anchor collecting the structural fields, de-duped by fingerprint. */
function walkRaw(peer: ProbeChainCert | null | undefined): ProbeChainCert[] {
  const out: ProbeChainCert[] = [];
  let curr: ProbeChainCert | null | undefined = peer;
  const seen = new Set<string>();
  while (curr && curr.fingerprint256 && !seen.has(curr.fingerprint256)) {
    seen.add(curr.fingerprint256);
    out.push(curr);
    const next = curr.issuerCertificate as ProbeChainCert | undefined;
    if (!next || next.fingerprint256 === curr.fingerprint256) break;
    curr = next;
  }
  return out;
}

/**
 * Zip the graded chain (readiness.chain) with the raw chain (fingerprints +
 * validity) by position — both are produced by the same leaf->anchor walk, so
 * index i is the same certificate. A cert with no fingerprint is skipped (it
 * cannot be de-duplicated or linked and would pollute the forest).
 */
export function buildProbeCertRows(
  peer: ProbeChainCert | null | undefined,
  readiness: SignatureReadiness,
  opts: { tenant: string },
): ProbeCertRow[] {
  const tenant = normTenant(opts.tenant);
  if (!tenant) return [];
  const raw = walkRaw(peer);
  const graded = readiness.chain || [];
  const n = Math.min(raw.length, graded.length);

  const rows: ProbeCertRow[] = [];
  for (let i = 0; i < n; i++) {
    const r = raw[i];
    const g: CertSignatureInfo = graded[i];
    const fp = r.fingerprint256;
    if (!fp) continue;

    // is_ca: trust the cert's own basicConstraints when Node exposes it; else
    // every issuer in a chain (i>=1) is a CA, and a self-signed cert is a root CA.
    const isCa = typeof r.ca === 'boolean' ? r.ca : (i >= 1 || g.selfSigned);

    const role: ProbeCertRow['roleAtSource'] =
      g.selfSigned ? (n > 1 ? 'trust_anchor' : 'root')
      : isCa ? 'intermediate'
      : 'leaf';

    rows.push({
      id: `cert:${tenant}:${fp.replace(/:/g, '').toLowerCase()}`,
      tenantName: tenant,
      fingerprint256: fp,
      subjectDn: g.subject || '(unknown subject)',
      issuerDn: g.issuer || '(unknown issuer)',
      isCa,
      isSelfSigned: g.selfSigned,
      signatureLabel: g.signatureAlgorithm,
      signingKeyBits: g.signingKeyBits,
      notAfter: toIso(r.valid_to),
      a1Status: g.status,
      pqSignature: g.pqSignature,
      roleAtSource: role,
    });
  }
  return rows;
}
