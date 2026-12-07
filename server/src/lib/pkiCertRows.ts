/**
 * Pure mapper: pki_certificates rows (+ pki_cert_sightings) -> PkiCert[] for the
 * fleet hierarchy engine (lib/pkiFleetHierarchy.ts). No DB, no I/O — the SQL
 * lives in the controller; this only reshapes rows so it is unit-testable and
 * the aggregation (distinct hosts/services per cert) is provable.
 *
 * Honesty: this NEVER grades. a1_status/pq_signature are read straight from the
 * stored row (A1 graded them at ingestion). An unknown/missing status stays
 * 'unknown' rather than being guessed.
 */
import { FipsStatus } from './fipsAlgorithmStatus';
import { PkiCert } from './pkiFleetHierarchy';

/** Shape of a pki_certificates row (snake_case, as returned by pg). */
export interface PkiCertRow {
  id: string;
  fingerprint256: string | null;
  subject_dn: string | null;
  issuer_dn: string | null;
  subject_key_id: string | null;
  authority_key_id: string | null;
  is_ca: boolean | null;
  is_self_signed: boolean | null;
  signature_label: string | null;
  signing_key_bits: number | null;
  not_after: string | Date | null;
  a1_status: string | null;
  pq_signature: boolean | null;
}

/** Shape of a pki_cert_sightings row relevant to blast radius. */
export interface PkiSightingRow {
  cert_id: string;
  host: string | null;
  service: string | null;
}

const VALID_STATUS: ReadonlySet<string> = new Set([
  'pq_approved', 'approved', 'acceptable', 'restricted',
  'disallowed', 'non_fips', 'not_applicable', 'unknown',
]);

const asStatus = (s: string | null): FipsStatus =>
  s && VALID_STATUS.has(s) ? (s as FipsStatus) : 'unknown';

const iso = (d: string | Date | null): string | null =>
  d == null ? null : (d instanceof Date ? d.toISOString() : String(d));

/**
 * Join cert rows with their sightings into graded PkiCert inputs. `hosts` and
 * `services` are the DISTINCT non-empty sighting values per cert (the blast
 * radius counts them) — absent sightings simply yield empty arrays, never a
 * fabricated count.
 */
export function rowsToPkiCerts(
  certRows: PkiCertRow[],
  sightingRows: PkiSightingRow[] = [],
): PkiCert[] {
  const hostsBy = new Map<string, Set<string>>();
  const svcsBy = new Map<string, Set<string>>();
  for (const s of sightingRows) {
    if (s.host) (hostsBy.get(s.cert_id) ?? hostsBy.set(s.cert_id, new Set()).get(s.cert_id)!).add(s.host);
    if (s.service) (svcsBy.get(s.cert_id) ?? svcsBy.set(s.cert_id, new Set()).get(s.cert_id)!).add(s.service);
  }

  return certRows.map((r): PkiCert => ({
    id: r.id,
    fingerprint256: r.fingerprint256,
    subjectDn: r.subject_dn || '(unknown subject)',
    issuerDn: r.issuer_dn || '(unknown issuer)',
    subjectKeyId: r.subject_key_id,
    authorityKeyId: r.authority_key_id,
    isCa: !!r.is_ca,
    isSelfSigned: !!r.is_self_signed,
    a1Status: asStatus(r.a1_status),
    pqSignature: !!r.pq_signature,
    signatureLabel: r.signature_label,
    signingKeyBits: r.signing_key_bits,
    notAfter: iso(r.not_after),
    hosts: [...(hostsBy.get(r.id) ?? [])],
    services: [...(svcsBy.get(r.id) ?? [])],
  }));
}
