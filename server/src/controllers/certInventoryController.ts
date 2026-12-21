import { Request, Response } from 'express';
import pool from '../config/db';
import { resolveScope } from './pkiHierarchyController';
import { buildInventoryView, summarizeInventory, isPublicClientAuth } from '../lib/certInventory';

const MAX_ROWS = 5000;

/**
 * GET /api/pki/inventory — certificates, where they are, and when they expire.
 *
 * Tenant-scoped like the CA hierarchy. The fleet-wide view (super-admin only) returns
 * counts without certificates, because names, hosts and paths belong to the tenants.
 */
export const getCertInventory = async (req: Request, res: Response) => {
  try {
    const s = resolveScope(req, res);
    if (s.handled) return;
    const where = s.collective ? '' : `WHERE LOWER(COALESCE(tenant_name, '')) = LOWER($1)`;
    const params = s.collective ? [] : [s.tenant];

    const certs = await pool.query(
      `SELECT id, fingerprint256, subject_dn, issuer_dn, serial_number, is_ca, is_self_signed,
              signature_label, a1_status, not_before, not_after, san_dns, san_ip, san_count,
              ext_key_usage, public_key_algorithm, public_key_bits, is_public_tls
         FROM pki_certificates ${where}
        ORDER BY is_ca, not_after NULLS LAST
        ${s.collective ? '' : `LIMIT ${MAX_ROWS + 1}`}`, params);
    const truncated = !s.collective && certs.rows.length > MAX_ROWS;
    const rows = truncated ? certs.rows.slice(0, MAX_ROWS) : certs.rows;
    // Only locations of the certificates just read, so another tenant's cannot appear.
    const sightings = rows.length
      ? (await pool.query(
          `SELECT cert_id, source, host, path, service, confidence, managed_by, detail, seen_at
             FROM pki_cert_sightings WHERE cert_id = ANY($1) ORDER BY source DESC, host, path`, [rows.map(r => r.id)])).rows
      : [];
    const hosts = (await pool.query(
      `SELECT COUNT(*)::int AS total, COUNT(cert_inventory_at)::int AS reporting FROM fleet_machines ${where}`, params)).rows[0];

    const view = buildInventoryView(rows, sightings);
    res.json({
      scope: s.collective ? 'collective' : s.tenant,
      collective: s.collective,
      generatedAt: new Date().toISOString(),
      summary: summarizeInventory(view),
      hosts,
      truncated,
      certificates: s.collective ? [] : view.map(c => ({ ...c, publicClientAuth: isPublicClientAuth(c) })),
    });
  } catch (err) {
    console.error('Error building certificate inventory:', err);
    if (!res.headersSent) res.status(500).json({ error: 'Failed to load the certificate inventory.' });
  }
};
