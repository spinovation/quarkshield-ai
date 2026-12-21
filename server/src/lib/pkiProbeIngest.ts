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
 *   - AKI/SKI are read from the DER (parseCertExtensions). When a certificate has
 *     none, or cannot be parsed, they stay null and the forest links by DN. We do
 *     NOT fabricate key-id links.
 *   - is_ca is taken from the cert's own basicConstraints (`ca`) when Node
 *     exposes it, else derived from chain position (every issuer in a chain is a
 *     CA); the leaf is not a CA unless it is self-signed.
 */
import { X509Certificate, createHash } from 'crypto';
import { ChainCert, CertSignatureInfo, SignatureReadiness, parseCertExtensions, parseSignatureOid } from './certSignature';
import { CertRow } from './certInventory';
import { FipsStatus } from './fipsAlgorithmStatus';

/** Node PeerCertificate carries a couple of fields beyond the ChainCert subset. */
interface ProbeChainCert extends ChainCert {
  valid_from?: string;
  valid_to?: string;          // e.g. "Nov  7 00:00:00 2025 GMT"
  serialNumber?: string;
  subjectaltname?: string;    // "DNS:a.example.com, IP Address:192.0.2.1"
  ext_key_usage?: string[];   // OIDs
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

const EKU_NAME: Record<string, string> = {
  '1.3.6.1.5.5.7.3.1': 'serverAuth', '1.3.6.1.5.5.7.3.2': 'clientAuth', '1.3.6.1.5.5.7.3.3': 'codeSigning',
  '1.3.6.1.5.5.7.3.4': 'emailProtection', '1.3.6.1.5.5.7.3.8': 'timeStamping', '1.3.6.1.5.5.7.3.9': 'ocspSigning',
  '2.5.29.37.0': 'any',
};
const KEY_NAME: Record<string, string> = { rsa: 'RSA', 'rsa-pss': 'RSA', ec: 'ECDSA', ed25519: 'Ed25519', ed448: 'Ed448' };
const CURVE_BITS: Record<string, number> = { prime256v1: 256, secp384r1: 384, secp521r1: 521, secp224r1: 224 };

/** Public key facts, or nulls when Node does not support the key type. */
function publicKeyFacts(der: Buffer | undefined) {
  const none = { algorithm: null as string | null, bits: null as number | null, spki: null as string | null };
  if (!der) return none;
  try {
    const key = new X509Certificate(der).publicKey;
    const type = key.asymmetricKeyType || '';
    const d = key.asymmetricKeyDetails;
    return {
      algorithm: KEY_NAME[type] || type.toUpperCase() || null,
      bits: d?.modulusLength ?? (d?.namedCurve ? CURVE_BITS[d.namedCurve] ?? null : null) ?? (type === 'ed25519' ? 256 : null),
      spki: createHash('sha256').update(key.export({ type: 'spki', format: 'der' })).digest('hex'),
    };
  } catch { return none; }
}

/** Complete the probe's rows with the inventory fields, matched by fingerprint. */
export function probeInventoryRows(peer: ProbeChainCert | null | undefined, rows: ProbeCertRow[]): CertRow[] {
  const raw = new Map(walkRaw(peer).map(c => [c.fingerprint256, c]));
  return rows.map(r => {
    const c = raw.get(r.fingerprint256);
    const ext = c?.raw ? parseCertExtensions(c.raw) : null;
    const key = publicKeyFacts(c?.raw);
    const names = String(c?.subjectaltname || '').split(', ');
    const dns = names.filter(n => n.startsWith('DNS:')).map(n => n.slice(4));
    const ips = names.filter(n => n.startsWith('IP Address:')).map(n => n.slice(11));
    return {
      id: r.id, tenant_name: r.tenantName, fingerprint256: r.fingerprint256,
      // Some public CAs no longer set a CN, which the grader reports as "Unknown".
      subject_dn: r.subjectDn === 'Unknown' && dns[0] ? dns[0] : r.subjectDn,
      issuer_dn: r.issuerDn,
      subject_key_id: ext?.subjectKeyId ?? null, authority_key_id: ext?.authorityKeyId ?? null,
      serial_number: c?.serialNumber ? c.serialNumber.toLowerCase().replace(/^0+(?=.)/, '') : null,
      is_ca: r.isCa, path_len: null, is_self_signed: r.isSelfSigned,
      signature_oid: c?.raw ? parseSignatureOid(c.raw) : null,
      signature_label: r.signatureLabel, signing_key_bits: r.signingKeyBits,
      not_before: toIso(c?.valid_from), not_after: r.notAfter,
      a1_status: r.a1Status, pq_signature: r.pqSignature,
      san_dns: dns.slice(0, 100), san_ip: ips.slice(0, 100), san_count: dns.length + ips.length,
      ext_key_usage: (c?.ext_key_usage || []).map(o => EKU_NAME[o] || o),
      public_key_algorithm: key.algorithm, public_key_bits: key.bits, spki_sha256: key.spki,
      is_public_tls: ext ? ext.publicTls : null,
    };
  });
}
