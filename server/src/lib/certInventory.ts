/**
 * Certificate inventory: checks agent-reported certificate facts, turns them into
 * pki_certificates / pki_cert_sightings rows, and works out expiry status.
 *
 * PURE (no DB, no I/O). The database writes are in lib/certInventoryStore.ts.
 *
 * - Agent data is untrusted. Every field is checked; an invalid certificate is skipped
 *   and never fails the scan that carried it.
 * - A1 (lib/fipsAlgorithmStatus, via gradeSignature) is the only grader. A grade sent by
 *   an agent is ignored.
 * - Expiry status is worked out when read, never stored, so it cannot go stale.
 */
import { createHash } from 'crypto';
import { gradeSignature } from './certSignature';

export type SightingSource = 'agent' | 'agent_service' | 'agent_probe' | 'probe';
export type Confidence = 'high' | 'medium' | 'low';

/** Column names match the tables, so rows can be bulk-inserted as JSON. */
export interface CertRow {
  id: string; tenant_name: string; fingerprint256: string;
  subject_dn: string; issuer_dn: string;
  subject_key_id: string | null; authority_key_id: string | null; serial_number: string | null;
  is_ca: boolean; path_len: number | null; is_self_signed: boolean;
  signature_oid: string | null; signature_label: string; signing_key_bits: number | null;
  not_before: string | null; not_after: string | null;
  a1_status: string; pq_signature: boolean;
  san_dns: string[]; san_ip: string[]; san_count: number; ext_key_usage: string[];
  public_key_algorithm: string | null; public_key_bits: number | null; spki_sha256: string | null;
  is_public_tls: boolean | null;
}

export interface SightingRow {
  cert_id: string; source: SightingSource; source_ref: string; role_at_source: string;
  host: string | null; service: string | null; machine_id: string | null;
  path: string | null; confidence: Confidence; managed_by: string | null;
  detail: Record<string, unknown> | null;
}

const MAX_CERTS = 3000;
const MAX_NAMES = 100;

const str = (v: unknown, max: number): string =>
  typeof v === 'string' ? v.replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, max) : '';
const hex = (v: unknown, max: number): string | null =>
  typeof v === 'string' && v.length > 0 && v.length <= max && /^[0-9a-f]+$/i.test(v) ? v.toLowerCase() : null;
const int = (v: unknown, max: number): number | null =>
  typeof v === 'number' && Number.isInteger(v) && v > 0 && v <= max ? v : null;
const list = (v: unknown, max: number): string[] =>
  Array.isArray(v) ? v.slice(0, MAX_NAMES).map(x => str(x, max)).filter(Boolean) : [];
const date = (v: unknown): string | null => {
  if (typeof v !== 'string' || v.length > 40) return null;
  const d = new Date(v);
  // PostgreSQL accepts years up to 294276; certificates never need more than 9999.
  return isNaN(d.getTime()) || d.getUTCFullYear() < 1950 || d.getUTCFullYear() > 9999 ? null : d.toISOString();
};
const oneOf = <T extends string>(v: unknown, allowed: readonly T[], fallback: T): T =>
  allowed.includes(v as T) ? (v as T) : fallback;

export const normTenant = (t: string) => String(t || '').trim().toLowerCase();

/** 64 hex digits -> "AA:BB:...", the form Node's TLS API reports and the table stores. */
const colonFingerprint = (h: string) => h.toUpperCase().match(/../g)!.join(':');

const shortHash = (...parts: string[]) =>
  createHash('sha256').update(parts.join('\u0000')).digest('hex').slice(0, 24);

/** One agent `certificate` object -> a row, or null when it is not usable. */
export function certRowFromAgent(raw: any, tenantName: string): CertRow | null {
  const tenant = normTenant(tenantName);
  if (!tenant || !raw || typeof raw !== 'object') return null;
  const fp = hex(raw.sha256, 64);
  if (!fp || fp.length !== 64) return null;

  const dns = list(raw.dnsNames, 253);
  const ips = list(raw.ipAddresses, 45);
  const oid = typeof raw.signatureOid === 'string' && /^\d+(\.\d+){1,30}$/.test(raw.signatureOid) ? raw.signatureOid : null;
  const bits = int(raw.signingKeyBits, 32768);
  const grade = gradeSignature(oid, bits);
  return {
    id: `cert:${tenant}:${fp}`,
    tenant_name: tenant,
    fingerprint256: colonFingerprint(fp),
    // The table keeps display names (CN, then organisation), as the public probe does.
    // Links between certificates use the key identifiers first. Some public CAs no longer
    // set a CN, so the first DNS name stands in for a subject.
    subject_dn: str(raw.subjectCn, 500) || str(raw.subjectOrg, 500) || dns[0] || ips[0] || '(no subject name)',
    issuer_dn: str(raw.issuerCn, 500) || str(raw.issuerOrg, 500) || '(no issuer name)',
    subject_key_id: hex(raw.subjectKeyId, 128),
    authority_key_id: hex(raw.authorityKeyId, 128),
    serial_number: hex(raw.serial, 128),
    is_ca: raw.isCa === true,
    path_len: raw.pathLen === 0 ? 0 : int(raw.pathLen, 100),
    is_self_signed: raw.selfSigned === true,
    signature_oid: oid,
    signature_label: grade.label,
    signing_key_bits: bits,
    not_before: date(raw.notBefore),
    not_after: date(raw.notAfter),
    a1_status: grade.status,
    pq_signature: grade.pqSignature,
    san_dns: dns,
    san_ip: ips,
    san_count: Math.max(int(raw.sanCount, 100000) ?? 0, dns.length + ips.length),
    ext_key_usage: list(raw.extKeyUsage, 80),
    public_key_algorithm: str(raw.publicKeyAlgorithm, 80) || null,
    public_key_bits: int(raw.publicKeyBits, 32768),
    spki_sha256: hex(raw.spkiSha256, 64),
    is_public_tls: raw.publicTls === true,
  };
}

const roleOf = (c: CertRow) => (c.is_ca ? (c.is_self_signed ? 'root' : 'intermediate') : 'leaf');

export interface AgentInventory {
  certs: CertRow[];
  sightings: SightingRow[];
  /** The upload describes the whole host, so locations missing from it are gone. */
  fullPicture: boolean;
  /** Endpoints probed from the host. Each reading replaces the previous one. */
  probedRefs: string[];
}

/** Collect every certificate and location from one agent upload. */
export function buildAgentInventory(
  body: { assets?: unknown; certificate_inventory?: unknown },
  ctx: { tenant: string; machineId: string; hostname: string },
): AgentInventory {
  const certs = new Map<string, CertRow>();
  const sightings = new Map<string, SightingRow>();
  const probedRefs = new Set<string>();

  const add = (raw: any, make: (c: CertRow) => Omit<SightingRow, 'cert_id' | 'role_at_source' | 'host' | 'machine_id'>) => {
    const row = certRowFromAgent(raw, ctx.tenant);
    if (!row || (!certs.has(row.id) && certs.size >= MAX_CERTS)) return;
    certs.set(row.id, row);
    const s: SightingRow = { cert_id: row.id, role_at_source: roleOf(row), host: ctx.hostname, machine_id: ctx.machineId, ...make(row) };
    sightings.set(`${s.cert_id}|${s.source}|${s.source_ref}`, s);
  };
  const addFile = (raw: any) => {
    const path = str(raw?.location, 1000);
    add(raw, () => ({
      source: 'agent', source_ref: `${ctx.machineId}#${shortHash(path)}`, service: null, path: path || null,
      confidence: 'low', managed_by: str(raw?.managedBy, 40) || null, detail: null,
    }));
  };

  for (const a of Array.isArray(body.assets) ? body.assets : []) {
    if (!a || typeof a !== 'object' || !a.certificate) continue;
    if (a.type !== 'network_probe') { addFile(a.certificate); continue; }
    const target = str(a.path, 255).toLowerCase();
    if (!target) continue;
    const ref = `${ctx.machineId}#${shortHash(target)}`;
    probedRefs.add(ref);
    add(a.certificate, () => ({
      source: 'agent_probe', source_ref: ref, service: target, path: null,
      confidence: 'high', managed_by: null, detail: null,
    }));
  }

  const inv = body.certificate_inventory as any;
  const fullPicture = !!inv && typeof inv === 'object' && inv.version === 1;
  if (fullPicture) {
    for (const c of Array.isArray(inv.certificates) ? inv.certificates : []) addFile(c);
    for (const s of (Array.isArray(inv.services) ? inv.services : []).slice(0, 500)) {
      if (!s || typeof s !== 'object') continue;
      const names = list(s.serverNames, 253);
      const listener = str(s.listener, 100);
      const certPath = str(s.certPath, 1000);
      const server = oneOf(s.server, ['nginx', 'apache'] as const, 'nginx');
      const live = oneOf(s.liveCheck, ['match', 'different', 'unreachable', 'not_checked'] as const, 'not_checked');
      const key = oneOf(s.keyMatch, ['match', 'mismatch', 'not_checked'] as const, 'not_checked');
      const port = listener.slice(listener.lastIndexOf(':') + 1);
      const name = names.find(n => n !== '_' && !/[~$^]/.test(n));
      const service = `${name || ctx.hostname}:${port}`;
      const ref = `${ctx.machineId}#${shortHash(server, listener, names.join(' '), certPath)}`;
      const detail = { server, serverNames: names, listener, configPath: str(s.configPath, 1000), keyPath: str(s.keyPath, 1000), keyMatch: key };
      add(s.certificate, () => ({
        source: 'agent_service', source_ref: ref, service, path: certPath || null,
        confidence: live === 'match' ? 'high' : 'medium',
        managed_by: str(s.certificate?.managedBy, 40) || null, detail: { ...detail, liveCheck: live },
      }));
      // What the service really presents is in use too, and may be the one that expires.
      if (live === 'different') {
        add(s.served, () => ({
          source: 'agent_service', source_ref: `${ref}#served`, service, path: null,
          confidence: 'medium', managed_by: null, detail: { ...detail, keyMatch: 'not_checked', liveCheck: 'served_instead' },
        }));
      }
    }
  }
  return { certs: [...certs.values()], sightings: [...sightings.values()], fullPicture, probedRefs: [...probedRefs] };
}

// ---- Expiry -------------------------------------------------------------------------

export type ExpiryStatus = 'expired' | 'critical' | 'warning' | 'upcoming' | 'ok' | 'unknown';
export const EXPIRY_ORDER: Record<ExpiryStatus, number> = { expired: 0, critical: 1, warning: 2, upcoming: 3, unknown: 4, ok: 5 };

const DAY = 86_400_000;
/** At or below this lifetime, status follows the share of lifetime left, not fixed days. */
export const SHORT_LIFETIME_DAYS = 90;
export const STALE_AFTER_DAYS = 14;

export function expiryStatus(
  notBefore: Date | string | null, notAfter: Date | string | null, now: Date = new Date(),
): { status: ExpiryStatus; daysLeft: number | null } {
  const end = notAfter ? new Date(notAfter).getTime() : NaN;
  if (isNaN(end)) return { status: 'unknown', daysLeft: null };
  const left = end - now.getTime();
  const daysLeft = Math.floor(left / DAY);
  if (left <= 0) return { status: 'expired', daysLeft };
  const start = notBefore ? new Date(notBefore).getTime() : NaN;
  const lifetime = end - start;
  if (lifetime > 0 && lifetime <= SHORT_LIFETIME_DAYS * DAY) {
    const share = left / lifetime;
    return { status: share < 0.1 ? 'critical' : share < 0.25 ? 'warning' : 'ok', daysLeft };
  }
  return { status: left <= 7 * DAY ? 'critical' : left <= 30 * DAY ? 'warning' : left <= 90 * DAY ? 'upcoming' : 'ok', daysLeft };
}

// ---- Reading ------------------------------------------------------------------------

export interface InventoryLocation {
  source: string; host: string | null; path: string | null; service: string | null;
  confidence: string | null; managedBy: string | null; lastSeen: string; stale: boolean;
  server: string | null; liveCheck: string | null; keyMatch: string | null; configPath: string | null;
}

export interface InventoryCert {
  id: string; subject: string; issuer: string; names: string[]; nameCount: number;
  serial: string | null; fingerprint: string; isCa: boolean; selfSigned: boolean;
  keyAlgorithm: string | null; keyBits: number | null; signature: string | null; a1Status: string;
  publicTls: boolean; clientAuth: boolean;
  notBefore: string | null; notAfter: string | null; status: ExpiryStatus; daysLeft: number | null;
  inUse: boolean; stale: boolean; lastSeen: string; managedBy: string[]; issues: string[]; locations: InventoryLocation[];
}

const isProbe = (source: string) => source === 'probe' || source === 'agent_probe';
const iso = (d: any): string | null => (d == null ? null : new Date(d).toISOString());

/** Join certificate and sighting rows into the dashboard's view, worst first. */
export function buildInventoryView(certRows: any[], sightingRows: any[], now: Date = new Date()): InventoryCert[] {
  const byCert = new Map<string, any[]>();
  for (const s of sightingRows) (byCert.get(s.cert_id) ?? byCert.set(s.cert_id, []).get(s.cert_id)!).push(s);

  const out: InventoryCert[] = [];
  for (const c of certRows) {
    const locations: InventoryLocation[] = (byCert.get(c.id) ?? []).map(s => ({
      source: s.source, host: s.host, path: s.path, service: s.service,
      confidence: s.confidence, managedBy: s.managed_by, lastSeen: iso(s.seen_at)!,
      // Hosts report daily, so silence means something. An endpoint is read only when
      // someone asks, so its age is shown and never hides it from the counts.
      stale: !isProbe(s.source) && now.getTime() - new Date(s.seen_at).getTime() > STALE_AFTER_DAYS * DAY,
      server: s.detail?.server ?? null, liveCheck: s.detail?.liveCheck ?? null,
      keyMatch: s.detail?.keyMatch ?? null, configPath: s.detail?.configPath ?? null,
    }));
    if (!locations.length) continue; // no longer anywhere we know of
    const issues: string[] = [];
    if (locations.some(l => l.liveCheck === 'different')) issues.push('not_served');
    if (locations.some(l => l.liveCheck === 'served_instead')) issues.push('served_instead');
    if (locations.some(l => l.keyMatch === 'mismatch')) issues.push('key_mismatch');
    const expiry = expiryStatus(c.not_before, c.not_after, now);
    const lastSeen = locations.map(l => l.lastSeen).sort().pop()!;
    // Known only from an old reading: it may have been renewed since.
    if (['expired', 'critical', 'warning'].includes(expiry.status) && locations.every(l => isProbe(l.source)) &&
        now.getTime() - new Date(lastSeen).getTime() > DAY) issues.push('recheck');
    const eku: string[] = c.ext_key_usage || [];
    const names = [...(c.san_dns || []), ...(c.san_ip || [])];
    out.push({
      id: c.id, subject: c.subject_dn, issuer: c.issuer_dn, names,
      nameCount: c.san_count ?? names.length,
      serial: c.serial_number, fingerprint: c.fingerprint256, isCa: !!c.is_ca, selfSigned: !!c.is_self_signed,
      keyAlgorithm: c.public_key_algorithm, keyBits: c.public_key_bits,
      signature: c.signature_label, a1Status: c.a1_status || 'unknown',
      publicTls: c.is_public_tls === true, clientAuth: eku.includes('clientAuth'),
      notBefore: iso(c.not_before), notAfter: iso(c.not_after), ...expiry, lastSeen,
      // A file alone is not proof of use; a web server or a probed endpoint is.
      inUse: locations.some(l => !l.stale && (l.source !== 'agent') && l.liveCheck !== 'different'),
      stale: locations.every(l => l.stale),
      managedBy: [...new Set(locations.map(l => l.managedBy).filter((x): x is string => !!x))],
      issues, locations,
    });
  }
  return out.sort((a, b) =>
    Number(a.stale) - Number(b.stale) ||
    EXPIRY_ORDER[a.status] - EXPIRY_ORDER[b.status] ||
    Number(b.inUse) - Number(a.inUse) ||
    String(a.notAfter ?? '9999').localeCompare(String(b.notAfter ?? '9999')) ||
    a.subject.localeCompare(b.subject));
}

/** Headline counts. CA certificates and stale locations are counted on their own. */
export function summarizeInventory(certs: InventoryCert[]) {
  const live = certs.filter(c => !c.isCa && !c.stale);
  const byStatus: Record<ExpiryStatus, number> = { expired: 0, critical: 0, warning: 0, upcoming: 0, ok: 0, unknown: 0 };
  for (const c of live) byStatus[c.status]++;
  return {
    total: live.length,
    inUse: live.filter(c => c.inUse).length,
    byStatus,
    caCertificates: certs.filter(c => c.isCa).length,
    notSeenRecently: certs.filter(c => !c.isCa && c.stale).length,
    publicClientAuth: live.filter(isPublicClientAuth).length,
    withIssues: live.filter(c => c.issues.length > 0).length,
  };
}

/** Public CAs are removing this usage, so these may stop working when renewed. */
export const isPublicClientAuth = (c: InventoryCert) => c.publicTls && c.clientAuth && !c.isCa && c.status !== 'expired';
