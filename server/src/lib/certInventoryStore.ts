/**
 * Database writes for the certificate inventory. The agent upload and the public probe
 * both write through here, so one set of replacement rules applies.
 */
import { PoolClient } from 'pg';
import pool from '../config/db';
import { AgentInventory, CertRow, SightingRow, buildAgentInventory, normTenant } from './certInventory';

const CERT_COLUMNS: (keyof CertRow)[] = [
  'id', 'tenant_name', 'fingerprint256', 'subject_dn', 'issuer_dn', 'subject_key_id', 'authority_key_id',
  'serial_number', 'is_ca', 'path_len', 'is_self_signed', 'signature_oid', 'signature_label', 'signing_key_bits',
  'not_before', 'not_after', 'a1_status', 'pq_signature', 'san_dns', 'san_ip', 'san_count', 'ext_key_usage',
  'public_key_algorithm', 'public_key_bits', 'spki_sha256', 'is_public_tls',
];
const SIGHTING_COLUMNS: (keyof SightingRow)[] = [
  'cert_id', 'source', 'source_ref', 'role_at_source', 'host', 'service', 'machine_id', 'path', 'confidence', 'managed_by', 'detail',
];
// The probe cannot always read these. An empty value must not erase one already known.
const KEEP_IF_NULL = new Set(['subject_key_id', 'authority_key_id', 'serial_number', 'path_len', 'signature_oid',
  'signing_key_bits', 'not_before', 'not_after', 'public_key_algorithm', 'public_key_bits', 'spki_sha256', 'is_public_tls']);

/**
 * Run `work` in a transaction that holds the tenant's inventory lock. Hosts of one tenant
 * share certificate rows, so without it one host's clean-up could delete a row another
 * host is about to point at.
 */
export async function withInventoryLock<T>(tenant: string, work: (db: PoolClient) => Promise<T>): Promise<T> {
  const db = await pool.connect();
  try {
    await db.query('BEGIN');
    await db.query('SELECT pg_advisory_xact_lock(hashtext($1))', [`pki:${normTenant(tenant)}`]);
    const result = await work(db);
    await db.query('COMMIT');
    return result;
  } catch (err) {
    await db.query('ROLLBACK').catch(() => {});
    throw err;
  } finally {
    db.release();
  }
}

export async function upsertCerts(db: PoolClient, certs: CertRow[]): Promise<void> {
  if (!certs.length) return;
  const cols = CERT_COLUMNS.join(', ');
  const updates = CERT_COLUMNS.filter(c => c !== 'id' && c !== 'tenant_name' && c !== 'fingerprint256')
    .map(c => KEEP_IF_NULL.has(c) ? `${c} = COALESCE(EXCLUDED.${c}, pki_certificates.${c})` : `${c} = EXCLUDED.${c}`);
  await db.query(
    `INSERT INTO pki_certificates (${cols}, last_seen)
     SELECT ${cols}, now() FROM jsonb_populate_recordset(NULL::pki_certificates, $1::jsonb)
     ON CONFLICT (tenant_name, fingerprint256) DO UPDATE SET ${updates.join(', ')}, last_seen = now()`,
    [JSON.stringify(certs)]);
}

export async function upsertSightings(db: PoolClient, sightings: SightingRow[]): Promise<void> {
  if (!sightings.length) return;
  const cols = SIGHTING_COLUMNS.join(', ');
  const updates = SIGHTING_COLUMNS.slice(3).map(c => `${c} = EXCLUDED.${c}`).join(', ');
  await db.query(
    `INSERT INTO pki_cert_sightings (${cols}, seen_at)
     SELECT ${cols}, now() FROM jsonb_populate_recordset(NULL::pki_cert_sightings, $1::jsonb)
     ON CONFLICT (cert_id, source, source_ref) DO UPDATE SET ${updates}, seen_at = now()`,
    [JSON.stringify(sightings)]);
}

/**
 * Remove a tenant's certificates that are no longer found anywhere. When CLM jobs and
 * bindings exist (Phase 1), certificates they refer to must be excluded here.
 */
export async function deleteUnlocatedCerts(db: PoolClient, tenant: string): Promise<void> {
  await db.query(
    `DELETE FROM pki_certificates c
      WHERE LOWER(c.tenant_name) = $1
        AND NOT EXISTS (SELECT 1 FROM pki_cert_sightings s WHERE s.cert_id = c.id)`,
    [normTenant(tenant)]);
}

async function store(db: PoolClient, inv: AgentInventory, ctx: { tenant: string; machineId: string }): Promise<void> {
  if (inv.fullPicture) {
    await db.query(
      `DELETE FROM pki_cert_sightings WHERE machine_id = $1 AND source IN ('agent', 'agent_service')`, [ctx.machineId]);
  }
  if (inv.probedRefs.length) {
    await db.query(
      `DELETE FROM pki_cert_sightings WHERE source = 'agent_probe' AND source_ref = ANY($1)`, [inv.probedRefs]);
  }
  await upsertCerts(db, inv.certs);
  await upsertSightings(db, inv.sightings);
  await deleteUnlocatedCerts(db, ctx.tenant);
  if (inv.fullPicture) {
    await db.query('UPDATE fleet_machines SET cert_inventory_at = now() WHERE id = $1', [ctx.machineId]);
  }
}

/**
 * Save the certificates in one agent upload. Never throws: the inventory is an addition
 * to the scan, and a problem here must not reject the scan itself.
 */
export async function ingestAgentCertificates(
  body: any, ctx: { tenant: string; machineId: string; hostname: string },
): Promise<void> {
  try {
    const inv = buildAgentInventory(body || {}, ctx);
    // Nothing to add and no statement about the host: an agent without this feature.
    if (!inv.fullPicture && !inv.sightings.length) return;
    await withInventoryLock(ctx.tenant, async db => {
      // The machine row can belong to another tenant if its upsert was refused.
      const owned = await db.query(
        'SELECT 1 FROM fleet_machines WHERE id = $1 AND LOWER(TRIM(tenant_name)) = $2', [ctx.machineId, normTenant(ctx.tenant)]);
      if (owned.rowCount) await store(db, inv, ctx);
    });
  } catch (err: any) {
    console.error('Certificate inventory not saved for', ctx.machineId, err?.message);
  }
}
