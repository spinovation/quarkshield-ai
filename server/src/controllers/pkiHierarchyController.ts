import { Request, Response } from 'express';
import * as tls from 'tls';
import pool from '../config/db';
import { isSuperRole, superNeedsGrant, denySupportAccess } from '../middleware/auth';
import { buildPkiForest } from '../lib/pkiFleetHierarchy';
import { rowsToPkiCerts, PkiCertRow, PkiSightingRow } from '../lib/pkiCertRows';
import { summarizeChainSignatures, ChainCert } from '../lib/certSignature';
import { buildProbeCertRows } from '../lib/pkiProbeIngest';
import { resolvePublicHost } from '../utils/ssrf';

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

/** Read one live TLS chain into pki_certificates (no cert DER returned to the socket). */
const fetchChain = (servername: string, port: number, pinnedAddress: string): Promise<ChainCert | null> =>
  new Promise((resolve) => {
    let done = false;
    const finish = (v: ChainCert | null) => { if (!done) { done = true; resolve(v); } };
    try {
      const s = tls.connect({ host: pinnedAddress, port, servername, rejectUnauthorized: false, timeout: 8000 }, () => {
        try { const peer = s.getPeerCertificate(true) as unknown as ChainCert; s.end(); finish(peer); }
        catch { try { s.destroy(); } catch { /* ignore */ } finish(null); }
      });
      s.on('error', () => { try { s.destroy(); } catch { /* ignore */ } finish(null); });
      s.on('timeout', () => { try { s.destroy(); } catch { /* ignore */ } finish(null); });
    } catch { finish(null); }
  });

/**
 * POST /api/pki/probe  { target }  (axis #2, Phase 1 — agentless ingestion)
 *
 * Open one short TLS connection to a public target, read the real certificate
 * chain, grade it via A1 (summarizeChainSignatures), and PERSIST each cert into
 * pki_certificates + pki_cert_sightings (source='probe') for the caller's
 * tenant. This is the first writer that lights up /api/pki/hierarchy without an
 * agent. Nothing here grades — buildProbeCertRows copies the A1 verdict.
 *
 * Write-scoped to ONE tenant: a tenant admin writes its own tenant; a super
 * admin may target a tenant (?tenant=) only with an active support grant. No
 * collective write. SSRF-guarded (public endpoints only, pinned address).
 */
export const probePkiChain = async (req: Request, res: Response) => {
  try {
    // Resolve the single write tenant (never collective for a write).
    const tenantParam = (req.body?.tenant as string) || (req.query.tenant as string) || '';
    const tenant = isSuperRole(req.user?.role) ? (tenantParam || req.user?.tenant || '') : (req.user?.tenant || '');
    if (!tenant) return res.status(400).json({ error: 'A tenant is required.' });
    if (superNeedsGrant(req)) return denySupportAccess(res, tenant);

    let target = String(req.body?.target || '').trim();
    if (!target) return res.status(400).json({ error: 'Target host:port or URL is required (e.g. cloudflare.com).' });
    target = target.replace(/^https?:\/\//i, '').split('/')[0];
    let host = target, port = 443;
    if (target.includes(':')) { const p = target.split(':'); host = p[0]; port = parseInt(p[1], 10) || 443; }
    if (!Number.isInteger(port) || port < 1 || port > 65535) return res.status(400).json({ error: 'Invalid port.' });

    // SSRF guard: public internet only, pinned to the verified address.
    let pinnedAddress: string;
    try { pinnedAddress = await resolvePublicHost(host); }
    catch (e: any) { return res.status(400).json({ error: `Refused: ${e.message}. Only public internet endpoints can be probed.` }); }

    const peer = await fetchChain(host, port, pinnedAddress);
    if (!peer || !(peer as any).fingerprint256) {
      return res.status(502).json({ error: `Could not read a certificate chain from ${host}:${port}.` });
    }
    const readiness = summarizeChainSignatures(peer);
    const rows = buildProbeCertRows(peer as any, readiness, { tenant });
    if (!rows.length) return res.status(502).json({ error: 'No usable certificates in the chain (no fingerprints).' });

    const sourceRef = `${host}:${port}`;
    let ingested = 0;
    for (const r of rows) {
      await pool.query(
        `INSERT INTO pki_certificates
           (id, tenant_name, fingerprint256, subject_dn, issuer_dn, is_ca, is_self_signed,
            signature_label, signing_key_bits, not_after, a1_status, pq_signature, last_seen)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12, now())
         ON CONFLICT (tenant_name, fingerprint256) DO UPDATE SET
           subject_dn = EXCLUDED.subject_dn, issuer_dn = EXCLUDED.issuer_dn,
           is_ca = EXCLUDED.is_ca, is_self_signed = EXCLUDED.is_self_signed,
           signature_label = EXCLUDED.signature_label, signing_key_bits = EXCLUDED.signing_key_bits,
           not_after = EXCLUDED.not_after, a1_status = EXCLUDED.a1_status,
           pq_signature = EXCLUDED.pq_signature, last_seen = now()`,
        [r.id, r.tenantName, r.fingerprint256, r.subjectDn, r.issuerDn, r.isCa, r.isSelfSigned,
         r.signatureLabel, r.signingKeyBits, r.notAfter, r.a1Status, r.pqSignature]
      );
      await pool.query(
        `INSERT INTO pki_cert_sightings (cert_id, source, source_ref, role_at_source, host, service, seen_at)
         VALUES ($1, 'probe', $2, $3, NULL, $4, now())
         ON CONFLICT (cert_id, source, source_ref) DO UPDATE SET
           role_at_source = EXCLUDED.role_at_source, service = EXCLUDED.service, seen_at = now()`,
        [r.id, sourceRef, r.roleAtSource, sourceRef]
      );
      ingested++;
    }

    return res.json({
      tenant,
      target: sourceRef,
      ingested,
      measured: readiness.measured,
      leafSignatureAlgorithm: readiness.leafSignatureAlgorithm,
      note: `${ingested} certificate${ingested === 1 ? '' : 's'} from ${sourceRef} ingested into the CA hierarchy for ${tenant}.`,
    });
  } catch (err) {
    console.error('Error ingesting PKI probe chain:', err);
    if (!res.headersSent) res.status(500).json({ error: 'Failed to ingest the probe chain.' });
  }
};
