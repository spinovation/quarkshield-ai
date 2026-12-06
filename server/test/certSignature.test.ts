import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseSignatureOid, labelForOid, summarizeChainSignatures, ChainCert } from '../src/lib/certSignature';
import { buildChainHierarchy } from '../src/lib/pkiHierarchy';

// Real self-signed certs (openssl), DER base64. Fixtures, not live keys — expired 2026-12-05.
const RSA_DER = Buffer.from(
  'MIIDBzCCAe+gAwIBAgIUd/fI4Jsb2V52CRUror7ASObIK/AwDQYJKoZIhvcNAQELBQAwEzERMA8GA1UEAwwIcnNhLXRlc3QwHhcNMjYxMjAzMTQxMjIyWhcNMjYxMjA1MTQxMjIyWjATMREwDwYDVQQDDAhyc2EtdGVzdDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBANwirXodFbEgC3d+o1Av7aoU1+RJupmvAcbEwNlaZJIopGIvsK+TbIN+ugHlFro8T2iHs4twHQY9qfWah01gbWexKv15vi5H6lB0GsV8eRiafII57Az2ELTJzjS0ZBTThDk13a4qMazAxDy5WAlMpxkD4CeUuu9sRy9lLdXB+MmgIW00nUoKHx61oX9p7cJr+Bxgdn+JNdqrgoxOYyiDSHIjvCa1w95d5y+D6NMUOe1A8rjypMUbDRj/CIK7aoi+ZUQfq6T3RwL2dQe1INbn+SOTPUvmiE4PrgYJ1KpNlDsxERdyw0FKSI+IIott0fqjzpR2CAkl6sE9TI81rRH/0AMCAwEAAaNTMFEwHQYDVR0OBBYEFG5hcJYKnLDC9lgz3plBOuIqOmmMMB8GA1UdIwQYMBaAFG5hcJYKnLDC9lgz3plBOuIqOmmMMA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEBAJ4b7WgkOCOhkGbiAvG09ZdV2AJlJM1hNpTPn26f/G2PTvLosVt0lAeD4xwblIHyOiedAjCu9f7K+unD2j2UXklbdUfLartOjnapinoz0VtwaeGjNyZ2vUztkjXYF2Iyb4VyMHHBEjAtChQlUCYtMpBD2BPRal2RDn9S+yNDcLaM2fP49M6aU8kmGU/w88wO23GaaLdM1iDEjH21fePpPAe4B+rKHrw2Zo5rN3Nq+qodiqWepcLoBwZfGlKW4UYa6kUMv/QahIsdpSXgwTLnZ2nmoar94+0865CIRQ2CIDdhYMVXWXdMwCap9hJ4L0gSyR1D1fEpj7k95DE4YyFfsUo=',
  'base64');
const EC_DER = Buffer.from(
  'MIIBeTCCAR+gAwIBAgIUL/v4M80/aCju4JHjIzokZYV75wUwCgYIKoZIzj0EAwIwEjEQMA4GA1UEAwwHZWMtdGVzdDAeFw0yNjEyMDMxNDEyMjJaFw0yNjEyMDUxNDEyMjJaMBIxEDAOBgNVBAMMB2VjLXRlc3QwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQ9G7oafIyX+ptN1xKpeAKEHKjP6eDCOcLjALgrTElUdhs0B70UVG4ITWtbTdiTOqYbfbM0ije1Quy8GVsb55aYo1MwUTAdBgNVHQ4EFgQUSVhUNCyE8yxJhPbdRp6KuTLvSCMwHwYDVR0jBBgwFoAUSVhUNCyE8yxJhPbdRp6KuTLvSCMwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNIADBFAiEA85uoxVxmHOnURSDJpXG8yKD0FSGaNd8diYseUaZRXOMCIFxHEZZebx5X0HjQy3yMDWDBFzkL1qRqx49oHOhSiLL3',
  'base64');

// Hand-built minimal DER whose signatureAlgorithm OID is ML-DSA-65 (2.16.840.1.101.3.4.3.18),
// to exercise the post-quantum path without a real Dilithium cert.
// SEQUENCE { SEQUENCE {} /*tbs*/, SEQUENCE { OID ml-dsa-65 }, BIT STRING {} }
const MLDSA_OID_BYTES = Buffer.from([0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12]);
const MLDSA_DER = (() => {
  const sigAlg = Buffer.concat([Buffer.from([0x30, 0x0b, 0x06, 0x09]), MLDSA_OID_BYTES]);
  const tbs = Buffer.from([0x30, 0x00]);
  const bitstr = Buffer.from([0x03, 0x01, 0x00]);
  const body = Buffer.concat([tbs, sigAlg, bitstr]);
  return Buffer.concat([Buffer.from([0x30, body.length]), body]);
})();

test('parseSignatureOid reads the real signatureAlgorithm OID from a cert DER', () => {
  assert.equal(parseSignatureOid(RSA_DER), '1.2.840.113549.1.1.11');
  assert.equal(parseSignatureOid(EC_DER), '1.2.840.10045.4.3.2');
  assert.equal(parseSignatureOid(MLDSA_DER), '2.16.840.1.101.3.4.3.18');
  assert.equal(parseSignatureOid(Buffer.from([0x01, 0x02])), null, 'garbage returns null, never throws');
});

test('labelForOid maps classical and post-quantum signature OIDs', () => {
  assert.equal(labelForOid('1.2.840.113549.1.1.11'), 'sha256WithRSAEncryption');
  assert.equal(labelForOid('1.2.840.10045.4.3.3'), 'ecdsa-with-SHA384');
  assert.equal(labelForOid('1.3.101.112'), 'Ed25519');
  assert.equal(labelForOid('2.16.840.1.101.3.4.3.18'), 'ML-DSA-65');
  assert.equal(labelForOid('2.16.840.1.101.3.4.3.20'), 'SLH-DSA');
  assert.equal(labelForOid(null), 'unknown');
});

test('a classical RSA-2048 chain is measured, not PQ, and flagged as the signature gap', () => {
  // RSA leaf signed by a 2048-bit issuer (self-signed root for the test).
  const root: ChainCert = { raw: RSA_DER, subject: { CN: 'ca' }, issuer: { CN: 'ca' }, bits: 2048, fingerprint256: 'ROOT' };
  root.issuerCertificate = root; // self-signed
  const leaf: ChainCert = { raw: RSA_DER, subject: { CN: 'leaf' }, issuer: { CN: 'ca' }, bits: 2048, fingerprint256: 'LEAF', issuerCertificate: root };

  const r = summarizeChainSignatures(leaf);
  assert.equal(r.measured, true);
  assert.equal(r.pqSignature, false);
  assert.equal(r.leafSignatureAlgorithm, 'sha256WithRSAEncryption');
  assert.equal(r.chain[0].status, 'acceptable', 'RSA-2048 signature is approved-with-sunset');
  assert.match(r.summary, /no post-quantum signature certificate/i);
});

test('an ECDSA P-256 signature grades acceptable (quantum-vulnerable, not PQ)', () => {
  const root: ChainCert = { raw: EC_DER, subject: { CN: 'ca' }, issuer: { CN: 'ca' }, bits: 256, fingerprint256: 'R' };
  root.issuerCertificate = root;
  const leaf: ChainCert = { raw: EC_DER, subject: { CN: 'leaf' }, issuer: { CN: 'ca' }, bits: 256, fingerprint256: 'L', issuerCertificate: root };
  const r = summarizeChainSignatures(leaf);
  assert.equal(r.measured, true);
  assert.equal(r.pqSignature, false);
  assert.equal(r.chain[0].signatureAlgorithm, 'ecdsa-with-SHA256');
  assert.equal(r.chain[0].status, 'acceptable');
});

test('ECDSA issuer with no .bits falls back to the curve name (graded, not unknown)', () => {
  // Node often omits PeerCertificate.bits for EC issuers; the curve name must still size it.
  const root: ChainCert = { raw: EC_DER, subject: { CN: 'ca' }, issuer: { CN: 'ca' }, asn1Curve: 'prime256v1', fingerprint256: 'R2' };
  root.issuerCertificate = root;
  const leaf: ChainCert = { raw: EC_DER, subject: { CN: 'leaf' }, issuer: { CN: 'ca' }, asn1Curve: 'prime256v1', fingerprint256: 'L2', issuerCertificate: root };
  const r = summarizeChainSignatures(leaf);
  assert.equal(r.chain[0].signatureAlgorithm, 'ecdsa-with-SHA256');
  assert.equal(r.chain[0].signingKeyBits, 256, 'curve name resolved P-256 without .bits');
  assert.equal(r.chain[0].status, 'acceptable', 'ECDSA P-256 is quantum-vulnerable, not "unknown"');
});

test('an ML-DSA-signed chain is post-quantum ready', () => {
  const root: ChainCert = { raw: MLDSA_DER, subject: { CN: 'pq-ca' }, issuer: { CN: 'pq-ca' }, bits: 0, fingerprint256: 'PR' };
  root.issuerCertificate = root;
  const leaf: ChainCert = { raw: MLDSA_DER, subject: { CN: 'pq-leaf' }, issuer: { CN: 'pq-ca' }, bits: 0, fingerprint256: 'PL', issuerCertificate: root };
  const r = summarizeChainSignatures(leaf);
  assert.equal(r.measured, true);
  assert.equal(r.pqSignature, true, 'every cert PQ-signed → chain is PQ ready');
  assert.equal(r.worstStatus, 'pq_approved');
  assert.match(r.summary, /quantum-safe/i);
});

test('an unreadable chain returns an honest unknown, never a false pass/fail', () => {
  const bad: ChainCert = { raw: Buffer.from([0x00, 0x01]), subject: { CN: 'x' }, issuer: { CN: 'x' }, fingerprint256: 'X' };
  const r = summarizeChainSignatures(bad);
  assert.equal(r.measured, false);
  assert.equal(r.worstStatus, 'unknown');
});

// Regression: a cross-signed root (cloudflare GTS Root R4 style) carries an RSA
// signature OID over an EC-384 key, so reading its OWN self-signature mislabels
// it RSA-384 → disallowed. That is the anchor's self-sig, which is NOT
// path-validated and must not govern the chain verdict. The certs it actually
// signs (via its real EC key, ecdsa) are fine.
const crossSignedChain = (): ChainCert => {
  const root: ChainCert = { raw: RSA_DER, subject: { CN: 'GTS Root R4' }, issuer: { CN: 'GTS Root R4' }, asn1Curve: 'secp384r1', fingerprint256: 'ROOT' };
  root.issuerCertificate = root; // self-signed trust anchor
  const inter: ChainCert = { raw: EC_DER, subject: { CN: 'WE1' }, issuer: { CN: 'GTS Root R4' }, asn1Curve: 'secp384r1', fingerprint256: 'INT', issuerCertificate: root };
  const leaf: ChainCert = { raw: EC_DER, subject: { CN: 'cloudflare.com' }, issuer: { CN: 'WE1' }, asn1Curve: 'prime256v1', fingerprint256: 'LEAF', issuerCertificate: inter };
  return leaf;
};

test('a self-signed trust anchor does NOT drag worstStatus down (cloudflare-style false disallowed)', () => {
  const r = summarizeChainSignatures(crossSignedChain());
  // the anchor's own node still shows the (mislabeled) severe status in the full chain...
  const anchor = r.chain[r.chain.length - 1];
  assert.equal(anchor.selfSigned, true, 'root is the self-signed anchor');
  assert.ok(['disallowed', 'restricted'].includes(anchor.status), 'anchor self-sig grades severe in isolation');
  // ...but it is excluded from the governing verdict, which is the healthy path.
  assert.notEqual(r.worstStatus, 'disallowed', 'anchor self-sig must not govern');
  assert.ok(['approved', 'acceptable'].includes(r.worstStatus), 'governing (leaf + intermediate) verdict');
});

test('worstStatus agrees with pkiHierarchy — both derived from the same chain', () => {
  // The whole point of the fix: the scalar verdict and the hierarchy view, both
  // built from this one SignatureReadiness, must not disagree.
  for (const chain of [crossSignedChain]) {
    const r = summarizeChainSignatures(chain());
    const h = buildChainHierarchy(r);
    assert.equal(r.worstStatus, h.worstStatus, 'summarize vs pkiHierarchy worstStatus must match');
  }
});
