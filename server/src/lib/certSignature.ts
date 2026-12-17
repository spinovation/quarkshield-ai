/**
 * Certificate signature-algorithm classification for the TLS probe — wires the probe's
 * cert chain into axis A1 (fipsAlgorithmStatus), so the probe REPORTS the real signature
 * algorithm instead of asserting "Certificates utilize classical RSA/ECDSA".
 *
 * Why this exists: Node's TLS `PeerCertificate` exposes the subject's public key, validity
 * and fingerprint, but NOT the algorithm the issuer used to SIGN the certificate. That
 * signature is what Shor's algorithm forges — and it is the axis the hyperscalers have NOT
 * closed (hybrid ML-KEM key exchange is now common; a PQ signature certificate is not). We
 * read the `signatureAlgorithm` OID straight from the DER and map it through the same A1
 * resolver the rest of the platform uses, so one table governs every signature verdict.
 *
 * The signature on certificate C is produced by C's ISSUER key, so each cert's signature is
 * graded with the issuer's key size (RSA modulus / EC curve); a self-signed root signs with
 * its own key.
 */
import { fipsAlgorithmStatus, FipsStatus, FIPS_STATUS_LABEL } from './fipsAlgorithmStatus';

/** The parts of a Node TLS PeerCertificate this module reads (structural, to avoid a hard tls dep). */
export interface ChainCert {
  raw?: Buffer;
  subject?: { CN?: string; O?: string } | null;
  issuer?: { CN?: string; O?: string } | null;
  bits?: number;
  asn1Curve?: string | null;
  fingerprint256?: string;
  issuerCertificate?: ChainCert | null;
}

export interface CertSignatureInfo {
  subject: string;
  issuer: string;
  signatureAlgorithm: string;   // human label, e.g. "sha256WithRSAEncryption", "ecdsa-with-SHA384", "ML-DSA-65"
  signingKeyBits: number | null; // the ISSUER key that produced this signature
  status: FipsStatus;            // A1 verdict for the signature
  statusLabel: string;
  pqSignature: boolean;          // true only for ML-DSA / SLH-DSA / LMS-XMSS
  selfSigned: boolean;
  rationale: string;
}

export interface SignatureReadiness {
  measured: boolean;             // false when no cert DER could be parsed (verdict then unknown)
  pqSignature: boolean;          // every GOVERNING cert is PQ-signed (self-signed anchor excluded)
  anyPqSignature: boolean;       // at least one governing cert is PQ-signed
  worstStatus: FipsStatus;       // weakest GOVERNING signature; the self-signed trust anchor is excluded (not path-validated) — matches lib/pkiHierarchy
  statusLabel: string;
  leafSignatureAlgorithm: string;
  summary: string;               // one-line, buyer-facing
  chain: CertSignatureInfo[];    // FULL chain incl. the anchor (flagged selfSigned) — pkiHierarchy re-derives its own view from this
}

// --- Minimal DER reader: pull the certificate's signatureAlgorithm OID. ------------------
// X.509: Certificate ::= SEQUENCE { tbsCertificate SEQUENCE, signatureAlgorithm SEQUENCE { OID, ... }, sig BIT STRING }

/** Read an ASN.1 length at `pos`; returns the value length and the bytes the header occupied. */
const readLen = (buf: Buffer, pos: number): { len: number; headerLen: number } => {
  const first = buf[pos];
  if ((first & 0x80) === 0) return { len: first, headerLen: 1 };
  const num = first & 0x7f;
  if (num === 0 || num > 4) throw new Error('unsupported length');
  let len = 0;
  for (let i = 0; i < num; i++) len = (len << 8) | buf[pos + 1 + i];
  return { len, headerLen: 1 + num };
};

const decodeOid = (bytes: Buffer): string => {
  if (bytes.length === 0) return '';
  const parts: number[] = [];
  const first = bytes[0];
  parts.push(Math.floor(first / 40), first % 40);
  let value = 0;
  for (let i = 1; i < bytes.length; i++) {
    value = (value << 7) | (bytes[i] & 0x7f);
    if ((bytes[i] & 0x80) === 0) { parts.push(value); value = 0; }
  }
  return parts.join('.');
};

/** Parse the signatureAlgorithm OID from an X.509 DER certificate, or null if it cannot be read. */
export const parseSignatureOid = (der: Buffer): string | null => {
  try {
    if (!der || der.length < 8 || der[0] !== 0x30) return null;
    let pos = 1;
    let h = readLen(der, pos); pos += h.headerLen;            // into Certificate body
    if (der[pos] !== 0x30) return null;                       // tbsCertificate SEQUENCE
    pos += 1;
    h = readLen(der, pos); pos += h.headerLen + h.len;        // skip tbsCertificate entirely
    if (der[pos] !== 0x30) return null;                       // signatureAlgorithm SEQUENCE
    pos += 1;
    h = readLen(der, pos); pos += h.headerLen;                // into the AlgorithmIdentifier
    if (der[pos] !== 0x06) return null;                       // OBJECT IDENTIFIER
    pos += 1;
    h = readLen(der, pos); pos += h.headerLen;
    return decodeOid(der.subarray(pos, pos + h.len));
  } catch {
    return null;
  }
};

// OID → (label fed to A1, pretty display). Labels are chosen so the A1 resolver's own
// tokenizer classifies them (e.g. "...WithRSAEncryption" → RSA + hash; "ML-DSA-65" → FIPS 204).
const OID_LABEL: Record<string, string> = {
  '1.2.840.113549.1.1.4': 'md5WithRSAEncryption',
  '1.2.840.113549.1.1.5': 'sha1WithRSAEncryption',
  '1.2.840.113549.1.1.11': 'sha256WithRSAEncryption',
  '1.2.840.113549.1.1.12': 'sha384WithRSAEncryption',
  '1.2.840.113549.1.1.13': 'sha512WithRSAEncryption',
  '1.2.840.113549.1.1.14': 'sha224WithRSAEncryption',
  '1.2.840.113549.1.1.10': 'RSASSA-PSS',
  '1.2.840.10045.4.1': 'ecdsa-with-SHA1',
  '1.2.840.10045.4.3.1': 'ecdsa-with-SHA224',
  '1.2.840.10045.4.3.2': 'ecdsa-with-SHA256',
  '1.2.840.10045.4.3.3': 'ecdsa-with-SHA384',
  '1.2.840.10045.4.3.4': 'ecdsa-with-SHA512',
  '1.3.101.112': 'Ed25519',
  '1.3.101.113': 'Ed448',
  '1.2.840.10040.4.3': 'dsa-with-SHA1',
  '2.16.840.1.101.3.4.3.1': 'dsa-with-SHA224',
  '2.16.840.1.101.3.4.3.2': 'dsa-with-SHA256',
  // FIPS 204 ML-DSA (pure)
  '2.16.840.1.101.3.4.3.17': 'ML-DSA-44',
  '2.16.840.1.101.3.4.3.18': 'ML-DSA-65',
  '2.16.840.1.101.3.4.3.19': 'ML-DSA-87',
};

/** Map a signatureAlgorithm OID to a human label; ML-DSA/SLH-DSA ranges handled generically. */
export const labelForOid = (oid: string | null): string => {
  if (!oid) return 'unknown';
  if (OID_LABEL[oid]) return OID_LABEL[oid];
  // FIPS 205 SLH-DSA parameter sets live at 2.16.840.1.101.3.4.3.20 .. .41
  const m = oid.match(/^2\.16\.840\.1\.101\.3\.4\.3\.(\d+)$/);
  if (m) {
    const n = Number(m[1]);
    if (n >= 17 && n <= 19) return 'ML-DSA';
    if (n >= 20 && n <= 41) return 'SLH-DSA';
  }
  return `OID ${oid}`;
};

const name = (c?: { CN?: string; O?: string } | null): string =>
  (c && (c.CN || c.O)) || 'Unknown';

/** NIST curve name → field size in bits. Node often omits `.bits` for EC issuers, so the curve
 *  name is the fallback — without it an ECDSA signature grades "unknown" instead of its real
 *  (quantum-vulnerable) status. */
const curveToBits = (curve?: string | null): number | null => {
  const c = String(curve || '').toLowerCase();
  if (/p-?521|secp521/.test(c)) return 521;
  if (/p-?384|secp384/.test(c)) return 384;
  if (/p-?256|secp256r1|prime256v1/.test(c)) return 256;
  if (/p-?224|secp224/.test(c)) return 224;
  if (/p-?192|prime192|secp192/.test(c)) return 192;
  return null;
};

/** Grade a signature from its OID and the issuer's key size: the one path into A1 for certificates. */
export const gradeSignature = (oid: string | null, signingKeyBits: number | null) => {
  const label = labelForOid(oid);
  const fips = fipsAlgorithmStatus({
    algorithm: label === 'unknown' || label.startsWith('OID ') ? '' : label,
    key_size: signingKeyBits,
    purpose: 'tls_certificate',
    type: 'certificate',
  });
  return { label, status: fips.status, pqSignature: fips.status === 'pq_approved', rationale: fips.rationale };
};

/** Facts that Node's PeerCertificate leaves out, read from the certificate extensions. */
export interface CertExtensions { subjectKeyId: string | null; authorityKeyId: string | null; publicTls: boolean }

/**
 * Read the key identifiers and the CA/Browser Forum policy marker from DER. Returns null
 * when the certificate cannot be parsed, so callers never mistake "unread" for "absent".
 */
export const parseCertExtensions = (der: Buffer): CertExtensions | null => {
  const node = (pos: number, end: number) => {
    const { len, headerLen } = readLen(der, pos + 1);
    const start = pos + 1 + headerLen;
    if (!(start + len <= end)) throw new Error('truncated');
    return { tag: der[pos], start, end: start + len };
  };
  const children = (n: { start: number; end: number }) => {
    const out: ReturnType<typeof node>[] = [];
    for (let p = n.start; p < n.end;) { const c = node(p, n.end); out.push(c); p = c.end; }
    return out;
  };
  const bytes = (n: { start: number; end: number }) => der.subarray(n.start, n.end);
  try {
    const tbs = children(node(0, der.length))[0];
    const out: CertExtensions = { subjectKeyId: null, authorityKeyId: null, publicTls: false };
    const wrapper = children(tbs).find(n => n.tag === 0xa3);
    if (!wrapper) return out;
    for (const ext of children(children(wrapper)[0])) {
      const parts = children(ext);
      const oid = decodeOid(bytes(parts[0]));
      const value = parts[parts.length - 1]; // OCTET STRING, after the optional "critical" flag
      if (oid === '2.5.29.14') out.subjectKeyId = bytes(children(value)[0]).toString('hex');
      else if (oid === '2.5.29.35') {
        const id = children(children(value)[0]).find(n => n.tag === 0x80);
        if (id) out.authorityKeyId = bytes(id).toString('hex');
      } else if (oid === '2.5.29.32') {
        out.publicTls = children(children(value)[0])
          .some(p => /^2\.23\.140\.1\.(1|2\.\d+)$/.test(decodeOid(bytes(children(p)[0]))));
      }
    }
    return out;
  } catch {
    return null;
  }
};

/** Classify one certificate's signature through axis A1. */
const classifyCert = (cert: ChainCert): CertSignatureInfo => {
  const issuerCert = cert.issuerCertificate;
  const selfSigned = !issuerCert || !issuerCert.fingerprint256 ||
    issuerCert.fingerprint256 === cert.fingerprint256;
  // The signature was made with the ISSUER's key; a self-signed root signs with its own.
  const signer = selfSigned ? cert : (issuerCert || cert);
  const signingKeyBits = signer.bits ?? curveToBits(signer.asn1Curve) ?? cert.bits ?? curveToBits(cert.asn1Curve) ?? null;

  const oid = cert.raw ? parseSignatureOid(cert.raw) : null;
  const grade = gradeSignature(oid, signingKeyBits);

  return {
    subject: name(cert.subject),
    issuer: name(cert.issuer),
    signatureAlgorithm: grade.label,
    signingKeyBits: signingKeyBits ?? null,
    status: grade.status,
    statusLabel: FIPS_STATUS_LABEL[grade.status],
    pqSignature: grade.pqSignature,
    selfSigned,
    rationale: grade.rationale,
  };
};

export const SEVERITY: Record<FipsStatus, number> = {
  disallowed: 7, non_fips: 6, restricted: 5, unknown: 4, acceptable: 3, approved: 2, pq_approved: 2, not_applicable: 0,
};

/**
 * Walk a TLS certificate chain and grade every signature. The chain's readiness is its
 * weakest signature: one classical link (an RSA-signed intermediate) leaves the whole
 * chain Shor-forgeable even if the leaf were PQ-signed.
 */
export const summarizeChainSignatures = (peerCert: ChainCert | null | undefined): SignatureReadiness => {
  const chain: CertSignatureInfo[] = [];
  let curr: ChainCert | null | undefined = peerCert;
  const seen = new Set<string>();
  while (curr && curr.fingerprint256 && !seen.has(curr.fingerprint256)) {
    seen.add(curr.fingerprint256);
    chain.push(classifyCert(curr));
    const next = curr.issuerCertificate;
    if (!next || next.fingerprint256 === curr.fingerprint256) break;
    curr = next;
  }

  const measured = chain.some(c => c.signatureAlgorithm !== 'unknown' && !c.signatureAlgorithm.startsWith('OID '));
  if (chain.length === 0 || !measured) {
    return {
      measured: false, pqSignature: false, anyPqSignature: false,
      worstStatus: 'unknown', statusLabel: FIPS_STATUS_LABEL.unknown,
      leafSignatureAlgorithm: chain[0]?.signatureAlgorithm || 'unknown',
      summary: 'Certificate signature algorithm could not be read from the presented chain.',
      chain,
    };
  }

  // Exclude the self-signed trust anchor from the governing verdict: a root's
  // own self-signature is not path-validated, and reading its signature OID
  // against a different-family key (e.g. an RSA sig label on an EC-384 root)
  // can mislabel it. This mirrors lib/pkiHierarchy exactly, so worstStatus here
  // and pkiHierarchy.worstStatus — both derived from this same chain — agree.
  // A lone self-signed cert (length 1) is the leaf and stays graded.
  const anchorExcluded = chain.length > 1 && chain[chain.length - 1].selfSigned;
  const governing = anchorExcluded ? chain.slice(0, -1) : chain;

  const worst = governing.reduce<FipsStatus>((w, c) => SEVERITY[c.status] > SEVERITY[w] ? c.status : w, 'pq_approved');
  const anyPq = governing.some(c => c.pqSignature);
  const allPq = governing.every(c => c.pqSignature);
  const leaf = chain[0];

  let summary: string;
  if (allPq) {
    summary = `Every certificate in the chain uses a post-quantum signature (${leaf.signatureAlgorithm}). Authentication is quantum-safe.`;
  } else if (anyPq) {
    summary = `Leaf is PQ-signed (${leaf.signatureAlgorithm}) but at least one CA in the chain still signs with a classical algorithm — the chain is only as strong as its weakest signature, so authentication remains forgeable by Shor.`;
  } else {
    summary = `Chain authenticated with classical ${leaf.signatureAlgorithm} — no post-quantum signature certificate is presented. Certificate authenticity is forgeable by a cryptographically relevant quantum computer (Shor); this is the gap transport-layer hybrid key exchange does not close.`;
  }

  return {
    measured: true,
    pqSignature: allPq,
    anyPqSignature: anyPq,
    worstStatus: worst,
    statusLabel: FIPS_STATUS_LABEL[worst],
    leafSignatureAlgorithm: leaf.signatureAlgorithm,
    summary,
    chain,
  };
};
