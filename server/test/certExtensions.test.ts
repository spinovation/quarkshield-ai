import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as tls from 'tls';
import { X509Certificate } from 'crypto';
import { parseCertExtensions } from '../src/lib/certSignature';

// Real certificates: the public roots that ship with Node.
test('key identifiers are read from every certificate in the Node root store', () => {
  let withSki = 0;
  for (const pem of tls.rootCertificates) {
    const c = new X509Certificate(pem);
    const ext = parseCertExtensions(c.raw);
    assert.ok(ext, `parsed: ${c.subject}`);
    if (ext!.subjectKeyId) { withSki++; assert.match(ext!.subjectKeyId, /^[0-9a-f]{16,128}$/); }
    if (ext!.authorityKeyId && ext!.subjectKeyId && c.subject === c.issuer) {
      assert.equal(ext!.authorityKeyId, ext!.subjectKeyId, `a root points at itself: ${c.subject}`);
    }
    assert.equal(ext!.publicTls, false, 'the policy marker is for server certificates, not roots');
  }
  assert.ok(withSki > 100);
});

test('damaged input returns null, not a wrong answer', () => {
  const der = new X509Certificate(tls.rootCertificates[0]).raw;
  for (const bad of [Buffer.alloc(0), Buffer.from('not a certificate'), der.subarray(0, 100), Buffer.alloc(50, 0x30)]) {
    assert.equal(parseCertExtensions(bad), null);
  }
});
