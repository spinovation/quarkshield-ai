/**
 * Quantum-risk classification of key and certificate findings uploaded by the agent. PURE.
 *
 * Total by construction: post-quantum names are tested first (they contain classical ones,
 * e.g. "ML-DSA", "X25519MLKEM768"), then each classical family as a whole word, and any other
 * name keeps the agent's own verdict. A name nobody recognises is never "not vulnerable" by
 * default.
 */
export type AssetRisk = 'critical' | 'high' | 'medium' | 'low' | 'secure';

export interface AssetVerdict {
  isVulnerable: boolean;
  riskLevel: AssetRisk;
  status: string;
  recommendation: string;
  explainer: string;
  complianceViolations: string[];
}

const KEY_ASSET_TYPES = new Set(['certificate', 'private_key', 'ssh_key', 'public_key', 'certificate_request', 'algorithm']);
/** Asset types that hold a key, a certificate or key-exchange parameters. */
export const isKeyAssetType = (type: unknown): boolean => typeof type === 'string' && KEY_ASSET_TYPES.has(type);

const PQ_KEM = /ML-?KEM|KYBER|SNTRUP/;
const PQ_SIGNATURE = /ML-?DSA|SLH-?DSA|FN-?DSA|FALCON|DILITHIUM|SPHINCS|XMSS|\b(?:LMS|HSS)\b/;
const PQ_STANDARD = /ML-?KEM|ML-?DSA|SLH-?DSA|XMSS|\b(?:LMS|HSS)\b/;
const isPostQuantumName = (algo: string): boolean => PQ_KEM.test(algo) || PQ_SIGNATURE.test(algo);

type Family = 'RSA' | 'EC' | 'XDH' | 'DSA' | 'DH';
const FAMILIES: [Family, RegExp][] = [
  ['RSA', /(?:^|[^A-Z]|WITH)RSA(?:SSA|ES|ENCRYPTION)?(?![A-Z])/],
  ['EC', /(?<![A-Z])(?:EC(?:DSA|DHE?|C)?|ED(?:DSA|25519|448))(?![A-Z])|SECP\d|PRIME256|NISTP\d|BRAINPOOL|\bP-\d{3}/],
  ['XDH', /(?<![A-Z])(?:X|CURVE)(?:25519|448)/],
  ['DSA', /(?<![A-Z])DS[AS](?![A-Z])/],
  ['DH', /(?<![A-Z])DHE?(?![A-Z])|DIFFIE/],
];

// Curves whose size is part of their definition.
const FIXED_BITS: [RegExp, number][] = [[/ED25519|X25519|CURVE25519/, 256], [/ED448/, 456], [/X448/, 448]];

/**
 * Key size to store; null when it is not known (the console shows N/A).
 *
 * A missing size is defaulted only for asymmetric families where a modulus or curve size is
 * meaningful. Never for symmetric ciphers, hashes, protocols or configs, never for
 * post-quantum algorithms (the parameter set is in the name), and never for a key the agent
 * reports as encrypted or sends with an explicit 0: its size is known to be unknown.
 */
export const resolveKeySize = (raw: any): number | null => {
  const algo = String(raw.algorithm || '').toUpperCase();
  const sent = raw.key_size || raw.keySize || null;
  if (isPostQuantumName(algo)) return sent;
  if (isKeyAssetType(raw.type)) {
    // Agents up to 2.3.4 sent "Ed25519-2048" for certificates in the Linux and macOS stores.
    const fixed = FIXED_BITS.find(([re]) => re.test(algo));
    if (fixed) return fixed[1];
    const unknown = raw.key_size === 0 || raw.keySize === 0
      || /ENCRYPTED/.test(algo) || (raw.type === 'private_key' && /\bencrypted\b/i.test(String(raw.description || '')));
    if (!sent && unknown) return null;
  }
  if (sent) return sent;
  const named = algo.match(/(?<![A-Z])(?:RSA|DSA|DH|ECDSA|ECDH|NISTP)-?(\d{3,5})(?!\d)/); // "RSA-4096"
  if (named) return Number(named[1]);
  if (/RSA|(?<!EC)DSA|DIFFIE|\bDH\b/.test(algo)) return 2048;                    // modulus default
  if (/ECDSA|ECDH|\bECC\b|\bEC\b|CURVE|ED25519|X25519/.test(algo)) return 256;  // curve default
  return null;
};

const vulnerable = (riskLevel: AssetRisk, recommendation: string, explainer: string, complianceViolations: string[]): AssetVerdict =>
  ({ isVulnerable: true, riskLevel, status: 'Quantum Vulnerable', recommendation, explainer, complianceViolations });

/** Verdict for a key asset (see isKeyAssetType). `size` is the result of resolveKeySize. */
export const classifyKeyAsset = (raw: any, size: number | null): AssetVerdict => {
  const algo = String(raw.algorithm || '').toUpperCase();
  const ssh = raw.type === 'ssh_key';

  if (isPostQuantumName(algo)) return postQuantum(algo, raw.type);

  const weak = (size ?? 2048) < 2048; // RSA, DSA and DH moduli only
  switch (FAMILIES.find(([, re]) => re.test(algo))?.[0]) {
    case 'RSA':
      return ssh
        // SSH keys are authentication (signature) keys → FIPS 204 (ML-DSA). SP 800-208 is the
        // LMS/XMSS hash-based-signature standard and does not apply. Sub-2048 RSA also fails SP 800-131A.
        ? vulnerable(weak ? 'critical' : 'high',
          'Upgrade OpenSSH to 9.8+ and adopt hybrid mlkem768x25519-sha256 or ML-DSA.',
          "RSA integer factorization is solved in polynomial time by Shor's algorithm.",
          ['CNSA 2.0', 'NIST FIPS 204 (ML-DSA)', 'EO 14028', ...(weak ? ['NIST SP 800-131A'] : [])])
        : vulnerable(weak ? 'critical' : 'high',
          'Deploy Composite X.509 certificates pairing classical signatures with ML-DSA.',
          "Shor's algorithm breaks RSA key pairs of any length.",
          ['CNSA 2.0', 'EO 14028']);
    case 'EC':
      return ssh
        ? vulnerable('high',
          'Configure hybrid post-quantum key exchange in ~/.ssh/config.',
          "Shor's algorithm breaks elliptic curve discrete logarithms.",
          ['CNSA 2.0', 'NIST FIPS 204 (ML-DSA)'])
        : vulnerable('high',
          'Transition to ML-DSA (FIPS 204) state-certified certificate authorities.',
          "Elliptic curve discrete logs are cracked in polynomial time by Shor's algorithm.",
          ['CNSA 2.0']);
    case 'DSA':
      return ssh
        ? vulnerable('critical',
          'Delete legacy DSA key immediately. Replace with ML-DSA.',
          'DSA is classically and quantum insecure.',
          ['NIST SP 800-131A', 'CNSA 2.0'])
        : vulnerable(weak ? 'critical' : 'high',
          'Retire this DSA key: FIPS 186-5 no longer approves DSA for signing. Replace with ML-DSA (FIPS 204).',
          "Shor's algorithm solves the discrete logarithms DSA relies on.",
          ['CNSA 2.0', 'NIST FIPS 186-5', ...(weak ? ['NIST SP 800-131A'] : [])]);
    // The explainers below say "key exchange" on purpose: classifyPurpose reads it.
    case 'XDH':
      return vulnerable('high',
        'Move to ML-KEM (FIPS 203), or a hybrid such as X25519MLKEM768.',
        "Elliptic curve key exchange is broken by Shor's algorithm; traffic recorded today can be decrypted later.",
        ['CNSA 2.0', 'NIST FIPS 203 (ML-KEM)']);
    case 'DH':
      return vulnerable(weak ? 'critical' : 'high',
        'Move to ML-KEM (FIPS 203), or a hybrid such as X25519MLKEM768.',
        "Diffie-Hellman key exchange is broken by Shor's algorithm; traffic recorded today can be decrypted later.",
        ['CNSA 2.0', 'NIST FIPS 203 (ML-KEM)', ...(weak ? ['NIST SP 800-131A'] : [])]);
  }
  return agentVerdict(raw, algo);
};

const postQuantum = (algo: string, type: string): AssetVerdict => {
  const kem = PQ_KEM.test(algo);
  let recommendation = 'No migration needed: this key uses a NIST-standardized post-quantum algorithm.';
  if (!PQ_STANDARD.test(algo)) {
    recommendation = `Post-quantum, but not a final NIST standard. Plan a move to ${kem ? 'ML-KEM (FIPS 203)' : 'ML-DSA (FIPS 204) or SLH-DSA (FIPS 205)'}.`;
  } else if (type === 'ssh_key') {
    recommendation = 'Maintain deployment. Fully compliant with NIST PQC standards.';
  } else if (type === 'certificate' && !kem) {
    recommendation = 'Compliant X.509 PQC certificate.';
  }
  return {
    isVulnerable: false, riskLevel: 'secure', status: 'Post-Quantum Secure', recommendation,
    explainer: kem ? 'Quantum-resistant key establishment.' : 'Quantum-resistant digital signature.',
    complianceViolations: [],
  };
};

const RISKS: readonly unknown[] = ['critical', 'high', 'medium', 'low', 'secure'];
const SAFE_STATUSES: readonly unknown[] = ['Post-Quantum Secure', 'Post-Quantum Ready'];
const REVIEW = 'Needs Review';
const OPEN_STATUSES: readonly unknown[] = [REVIEW, 'Quantum Vulnerable', 'Trust Anchor (informational)'];

/**
 * No family recognised: keep the agent's verdict, limited to the values the console knows. A
 * missing or self-contradicting verdict, or a key whose algorithm is itself encrypted, is
 * vulnerable pending review.
 */
const agentVerdict = (raw: any, algo: string): AssetVerdict => {
  const encrypted = /ENCRYPTED/.test(algo);
  const isVulnerable = encrypted || raw.isVulnerable !== false;
  const sentRisk = RISKS.includes(raw.riskLevel) ? raw.riskLevel as AssetRisk : null;
  const known = OPEN_STATUSES.includes(raw.status) || (!isVulnerable && SAFE_STATUSES.includes(raw.status));
  return {
    isVulnerable,
    riskLevel: isVulnerable ? (sentRisk && sentRisk !== 'secure' ? sentRisk : 'high') : (sentRisk ?? 'low'),
    status: known && !encrypted ? raw.status : REVIEW,
    recommendation: raw.recommendation || 'Review this asset and identify its algorithm.',
    explainer: raw.explainer || 'The algorithm was not recognized, so the quantum risk could not be derived from it.',
    complianceViolations: isVulnerable ? ['CNSA 2.0'] : [],
  };
};
