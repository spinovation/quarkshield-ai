/**
 * Internal signing keys — Phase 0: grade an identity provider's TOKEN-SIGNING keys.
 *
 * A JWKS (JSON Web Key Set), reached via OIDC discovery, lists the public keys an
 * IdP uses to SIGN login/identity tokens. Those signatures are what a quantum
 * adversary (Shor) would forge to mint a valid token for any account — the
 * "forge later" exposure that transport-layer PQC does NOT close. This module
 * maps each JWK onto axis A1 (fipsAlgorithmStatus) and reports the set's
 * readiness, weakest-first. Pure: the network fetch lives in the controller.
 *
 * Scope: a JWKS read is INFERENCE about one endpoint's signing posture. It is
 * labeled single-endpoint scope and never claims fleet coverage (Phase 1).
 */
import { fipsAlgorithmStatus, FipsStatus, FIPS_STATUS_LABEL } from './fipsAlgorithmStatus';

export interface Jwk {
  kty?: string;      // 'RSA' | 'EC' | 'OKP' | 'AKP' (PQ draft) | ...
  crv?: string;      // EC/OKP curve: 'P-256' | 'P-384' | 'P-521' | 'Ed25519' | 'Ed448'
  n?: string;        // RSA modulus (base64url)
  kid?: string;
  alg?: string;      // JOSE alg: 'RS256' | 'ES256' | 'EdDSA' | 'PS256' | 'ML-DSA-65' | ...
  use?: string;      // 'sig' | 'enc'
}

export interface SigningKeyInfo {
  kid: string;
  joseAlg: string;           // the JOSE `alg` (or inferred family) shown to the user
  algorithmLabel: string;    // human label fed to A1
  keyBits: number | null;
  status: FipsStatus;        // A1 verdict
  statusLabel: string;
  pqSignature: boolean;      // ML-DSA / SLH-DSA / LMS-XMSS
  rationale: string;
}

export interface SigningKeysReadiness {
  measured: boolean;         // false when no signing key could be read
  issuer: string | null;     // OIDC issuer, when discovered
  jwksUri: string | null;
  keyCount: number;
  worstStatus: FipsStatus;   // the set is only as ready as its weakest signing key
  statusLabel: string;
  pqAll: boolean;            // every signing key is PQ
  anyPq: boolean;
  keys: SigningKeyInfo[];    // worst-first
  summary: string;           // buyer-facing forgery sentence
  scopeNote: string;
}

const SEVERITY: Record<FipsStatus, number> = {
  disallowed: 7, non_fips: 6, restricted: 5, unknown: 4, acceptable: 3, approved: 2, pq_approved: 2, not_applicable: 0,
};

const SCOPE_NOTE =
  'Signing-key posture inferred from this endpoint\'s published JWKS; ' +
  'single-endpoint scope. Fleet-wide signing-key inventory (code, SSH, git, ' +
  'artifact signing) is Phase 1.';

const crvToBits = (crv?: string): number | null => {
  const c = String(crv || '').toUpperCase();
  if (/P-?521/.test(c)) return 521;
  if (/P-?384/.test(c)) return 384;
  if (/P-?256/.test(c)) return 256;
  if (/ED25519|X25519/.test(c)) return 256;
  if (/ED448|X448/.test(c)) return 448;
  return null;
};

const rsaBits = (n?: string): number | null => {
  if (!n) return null;
  try {
    // base64url modulus → byte length → bits. Strip a leading 0x00 sign byte.
    const buf = Buffer.from(n, 'base64url');
    const len = buf.length > 0 && buf[0] === 0 ? buf.length - 1 : buf.length;
    return len > 0 ? len * 8 : null;
  } catch {
    return null;
  }
};

const hashFromAlg = (alg: string): string | null => {
  if (/256/.test(alg)) return 'SHA-256';
  if (/384/.test(alg)) return 'SHA-384';
  if (/512/.test(alg)) return 'SHA-512';
  return null;
};

/** Map one JWK onto an A1 FipsInput and grade it. */
const classifyJwk = (k: Jwk): SigningKeyInfo => {
  const kty = String(k.kty || '').toUpperCase();
  const alg = String(k.alg || '').trim();
  const joseAlg = alg || kty || 'unknown';

  let algorithmLabel = '';
  let keyBits: number | null = null;

  if (/ML-?DSA|DILITHIUM|SLH-?DSA|SPHINCS|FALCON/i.test(alg) || /ML-?DSA|DILITHIUM|SLH-?DSA/i.test(kty)) {
    // Post-quantum signature (FIPS 204 / 205). Pass the label straight to A1.
    algorithmLabel = alg || kty;
  } else if (kty === 'RSA' || /^(RS|PS)\d/.test(alg)) {
    algorithmLabel = 'RSA';
    keyBits = rsaBits(k.n);
  } else if (kty === 'EC' || /^ES\d/.test(alg)) {
    keyBits = crvToBits(k.crv);
    algorithmLabel = `ECDSA ${k.crv || ''}`.trim();
  } else if (kty === 'OKP' || /EDDSA/i.test(alg)) {
    const c = String(k.crv || '').trim();
    algorithmLabel = c || 'Ed25519';
    keyBits = crvToBits(k.crv);
  } else {
    algorithmLabel = ''; // unknown → A1 returns unknown, never a false pass
  }

  const fips = fipsAlgorithmStatus({
    algorithm: algorithmLabel,
    key_size: keyBits,
    hash_algorithm: hashFromAlg(alg),
    purpose: 'code_or_data_signing',
    type: 'signature',
  });

  return {
    kid: k.kid || '(no kid)',
    joseAlg,
    algorithmLabel: algorithmLabel || 'unknown',
    keyBits,
    status: fips.status,
    statusLabel: FIPS_STATUS_LABEL[fips.status],
    pqSignature: fips.status === 'pq_approved',
    rationale: fips.rationale,
  };
};

/**
 * Grade a JWKS. `keys` is the parsed `keys` array; opts carry discovery context.
 * Only signature-use keys are graded (JWKs with use==='enc' are skipped — they
 * encrypt, they do not sign tokens). Never throws.
 */
export const gradeJwks = (
  keys: Jwk[] | null | undefined,
  opts: { issuer?: string | null; jwksUri?: string | null } = {}
): SigningKeysReadiness => {
  const sigKeys = (Array.isArray(keys) ? keys : []).filter((k) => String(k.use || 'sig') !== 'enc');

  if (sigKeys.length === 0) {
    return {
      measured: false, issuer: opts.issuer ?? null, jwksUri: opts.jwksUri ?? null,
      keyCount: 0, worstStatus: 'unknown', statusLabel: FIPS_STATUS_LABEL.unknown,
      pqAll: false, anyPq: false, keys: [],
      summary: 'No token-signing keys could be read from the endpoint\'s JWKS.',
      scopeNote: SCOPE_NOTE,
    };
  }

  const graded = sigKeys.map(classifyJwk).sort((a, b) => SEVERITY[b.status] - SEVERITY[a.status]);
  const worst = graded.reduce<FipsStatus>((w, k) => (SEVERITY[k.status] > SEVERITY[w] ? k.status : w), 'pq_approved');
  const anyPq = graded.some((k) => k.pqSignature);
  const pqAll = graded.every((k) => k.pqSignature);

  let summary: string;
  if (pqAll) {
    summary = `All ${graded.length} token-signing key(s) use a post-quantum signature — identity tokens are quantum-safe.`;
  } else {
    const classical = graded.filter((k) => !k.pqSignature);
    const algs = Array.from(new Set(classical.map((k) => k.joseAlg))).join(', ');
    summary = `${classical.length} of ${graded.length} token-signing key(s) are classical (${algs}) and forgeable by a quantum computer (Shor) — an attacker could mint a valid identity token for any account. This is the gap transport-layer PQC does not close.`;
  }

  return {
    measured: true,
    issuer: opts.issuer ?? null,
    jwksUri: opts.jwksUri ?? null,
    keyCount: graded.length,
    worstStatus: worst,
    statusLabel: FIPS_STATUS_LABEL[worst],
    pqAll, anyPq,
    keys: graded,
    summary,
    scopeNote: SCOPE_NOTE,
  };
};
