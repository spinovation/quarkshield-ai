import { Request, Response } from 'express';
import pool from '../config/db';
import { isSuperRole, superNeedsGrant, denySupportAccess } from '../middleware/auth';
import { fipsAlgorithmStatus } from '../lib/fipsAlgorithmStatus';
import {
  classifySigningRole, buildSigningInventory, SigningKeyGraded,
} from '../lib/signingRole';

/**
 * GET /api/signing/inventory  (axis #3, Phase 1)
 *
 * Consolidated internal-signing-key inventory over EXISTING fleet / connector /
 * git / proxy findings (the `assets` table, every discovery source). Each key is
 * graded by A1 (lib/fipsAlgorithmStatus — the only grader) and classified into a
 * signing role (lib/signingRole), then rolled up worst-first with the role's
 * forgery sentence. See docs/INTERNAL_SIGNING_KEYS_DESIGN.md §9.
 *
 * Tenant-scoped exactly like the executive report: a tenant session sees its own
 * tenant; ?scope=collective is super-only (aggregate); a super targeting one
 * tenant needs an active support grant.
 */
export const getSigningInventory = async (req: Request, res: Response) => {
  try {
    const tenantParam = (req.query.tenant as string) || '';
    const collective = String(req.query.scope || '').toLowerCase() === 'collective' || tenantParam.toLowerCase() === 'all';

    if (collective && !isSuperRole(req.user?.role)) {
      return res.status(403).json({ error: 'Fleet-wide (collective) inventory requires a super-admin.' });
    }
    const tenant = collective ? '' : (tenantParam || req.user?.tenant || '');
    if (!collective && !tenant) return res.status(400).json({ error: 'A tenant is required.' });
    if (!collective && superNeedsGrant(req)) return denySupportAccess(res, tenant);

    // Superset of signing-candidate assets; the pure classifier makes the final
    // call and drops non-signing rows (null role). EXACT tenant match (never
    // LIKE) so a substring tenant can't pull another's keys.
    const where = collective ? '' : 'AND LOWER(COALESCE(tenant_name, \'\')) = LOWER($1)';
    const params: any[] = collective ? [] : [tenant];
    const q = await pool.query(
      `SELECT id, name, type, algorithm, key_size, hash_algorithm, purpose, path, description, source
         FROM assets
        WHERE (
              purpose IN ('code_or_data_signing','ssh_authentication')
           OR type IN ('ssh_key','signature','keystore','asymmetric_key')
           OR (COALESCE(name,'') || ' ' || COALESCE(description,'') || ' ' || COALESCE(path,''))
                ~* 'sign|jwt|jwks|saml|oidc|cosign|sigstore|notary|slsa|in-?toto|gpg|pgp|authenticode|codesign|ssh'
        ) ${where}`,
      params
    );

    const graded: SigningKeyGraded[] = [];
    for (const r of q.rows) {
      const role = classifySigningRole({
        type: r.type, name: r.name, algorithm: r.algorithm,
        purpose: r.purpose, path: r.path, description: r.description, source: r.source,
      });
      if (!role.role) continue; // not an internal signing key

      // A1 grades the SIGNATURE. Pass a signature purpose/type so the algorithm
      // is judged as a signing key (FIPS 204/205 as the PQ target), reusing the
      // asset's own purpose/type where they already are signature-shaped.
      const sigPurpose = (r.purpose === 'ssh_authentication' || r.purpose === 'code_or_data_signing')
        ? r.purpose : 'code_or_data_signing';
      const sigType = ['ssh_key', 'signature', 'keystore', 'certificate', 'ca_root'].includes(r.type)
        ? r.type : 'signature';
      const fips = fipsAlgorithmStatus({
        algorithm: r.algorithm || '', key_size: r.key_size,
        hash_algorithm: r.hash_algorithm, purpose: sigPurpose, type: sigType,
      });

      graded.push({
        id: r.id, name: r.name, algorithm: r.algorithm || 'unknown',
        keyBits: r.key_size ?? null,
        status: fips.status, pqSignature: fips.status === 'pq_approved',
        role: role.role, confidence: role.confidence, rule_id: role.rule_id,
        source: r.source ?? null,
      });
    }

    const inventory = buildSigningInventory(graded);
    return res.json({
      scope: collective ? 'collective' : tenant,
      collective,
      ...inventory,
    });
  } catch (err) {
    console.error('Error building signing-key inventory:', err);
    if (!res.headersSent) res.status(500).json({ error: 'Failed to build signing-key inventory.' });
  }
};
