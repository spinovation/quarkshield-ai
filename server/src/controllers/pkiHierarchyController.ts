import { Request, Response } from 'express';
import pool from '../config/db';
import { isSuperRole, superNeedsGrant, denySupportAccess } from '../middleware/auth';
import { buildPkiForest } from '../lib/pkiFleetHierarchy';
import { rowsToPkiCerts, PkiCertRow, PkiSightingRow } from '../lib/pkiCertRows';

/**
 * Fleet CA hierarchy + CA migration blast radius (axis #2, Phase 1).
 *
 *   GET /api/pki/hierarchy            -> the org CA forest (nodes + roots + readiness)
 *   GET /api/pki/readiness            -> just the readiness rollup
 *   GET /api/pki/ca/:id/blast-radius  -> one CA's migration blast radius
 *
 * All read pki_certificates (+ sightings) for the tenant, map rows -> PkiCert
 * with lib/pkiCertRows, and run the pure lib/pkiFleetHierarchy engine. A1
 * (lib/fipsAlgorithmStatus) graded each cert at ingestion; nothing here grades.
 *
 * Tenant-scoped exactly like the executive report / signing inventory: a tenant
 * session sees its own tenant; ?scope=collective is super-only; a super
 * targeting one tenant needs an active support grant. EXACT tenant match on the
 * canonical lowercase tenant_name (never LIKE).
 */

interface ScopeResolution {
  collective: boolean;
  tenant: string;
  handled: boolean; // true => a 4xx response was already sent; the caller must stop
}

function resolveScope(req: Request, res: Response): ScopeResolution {
  const tenantParam = (req.query.tenant as string) || '';
  const collective = String(req.query.scope || '').toLowerCase() === 'collective' || tenantParam.toLowerCase() === 'all';

  if (collective && !isSuperRole(req.user?.role)) {
    res.status(403).json({ error: 'Fleet-wide (collective) hierarchy requires a super-admin.' });
    return { collective, tenant: '', handled: true };
  }
  const tenant = collective ? '' : (tenantParam || req.user?.tenant || '');
  if (!collective && !tenant) {
    res.status(400).json({ error: 'A tenant is required.' });
    return { collective, tenant: '', handled: true };
  }
  if (!collective && superNeedsGrant(req)) {
    denySupportAccess(res, tenant);
    return { collective, tenant, handled: true };
  }
  return { collective, tenant, handled: false };
}

async function loadForest(collective: boolean, tenant: string) {
  const where = collective ? '' : 'WHERE LOWER(COALESCE(tenant_name, \'\')) = LOWER($1)';
  const params: any[] = collective ? [] : [tenant];

  const certs = await pool.query<PkiCertRow>(
    `SELECT id, fingerprint256, subject_dn, issuer_dn, subject_key_id, authority_key_id,
            is_ca, is_self_signed, signature_label, signing_key_bits, not_after,
            a1_status, pq_signature
       FROM pki_certificates ${where}`,
    params
  );

  // Only sightings for the certs we loaded, so a shared sighting table can't
  // leak another tenant's host/service names into this tenant's counts.
  const ids = certs.rows.map(r => r.id);
  let sightings: PkiSightingRow[] = [];
  if (ids.length) {
    const s = await pool.query<PkiSightingRow>(
      `SELECT cert_id, host, service FROM pki_cert_sightings WHERE cert_id = ANY($1)`,
      [ids]
    );
    sightings = s.rows;
  }

  return buildPkiForest(rowsToPkiCerts(certs.rows, sightings));
}

export const getPkiHierarchy = async (req: Request, res: Response) => {
  try {
    const s = resolveScope(req, res);
    if (s.handled) return;
    const forest = await loadForest(s.collective, s.tenant);
    return res.json({ scope: s.collective ? 'collective' : s.tenant, collective: s.collective, ...forest });
  } catch (err) {
    console.error('Error building PKI hierarchy:', err);
    if (!res.headersSent) res.status(500).json({ error: 'Failed to build PKI hierarchy.' });
  }
};

export const getPkiReadiness = async (req: Request, res: Response) => {
  try {
    const s = resolveScope(req, res);
    if (s.handled) return;
    const forest = await loadForest(s.collective, s.tenant);
    return res.json({
      scope: s.collective ? 'collective' : s.tenant,
      collective: s.collective,
      readiness: forest.readiness,
      scopeNote: forest.scopeNote,
    });
  } catch (err) {
    console.error('Error building PKI readiness:', err);
    if (!res.headersSent) res.status(500).json({ error: 'Failed to build PKI readiness.' });
  }
};

export const getCaBlastRadius = async (req: Request, res: Response) => {
  try {
    const s = resolveScope(req, res);
    if (s.handled) return;
    const caId = req.params.id;
    if (!caId) return res.status(400).json({ error: 'A CA id is required.' });

    const forest = await loadForest(s.collective, s.tenant);
    const br = forest.blastRadius.find(b => b.caId === caId);
    if (!br) {
      return res.status(404).json({ error: 'No such CA in this tenant\'s discovered certificates.' });
    }
    return res.json({ scope: s.collective ? 'collective' : s.tenant, collective: s.collective, blastRadius: br, scopeNote: forest.scopeNote });
  } catch (err) {
    console.error('Error building CA blast radius:', err);
    if (!res.headersSent) res.status(500).json({ error: 'Failed to build CA blast radius.' });
  }
};
