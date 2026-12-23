//go:build linux

package main

import (
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509/pkix"
	"strings"
	"testing"
)

// mergeTrustStore reads the file and fingerprint back out of Path.
func TestProcessCertBytes_pathCarriesFingerprint(t *testing.T) {
	c := makeCert(t, "Root", ecKey(t, elliptic.P256()), nil, asCA)
	r := processCertBytes(c.cert.Raw, "/etc/ssl/certs/ca-certificates.crt", map[string]bool{})
	if r == nil {
		t.Fatal("no finding")
	}
	path, fp, ok := strings.Cut(r.Path, storeFPMark)
	if !ok || path != "/etc/ssl/certs/ca-certificates.crt" || fp != newCertDetail(c.cert, "").SHA256 {
		t.Errorf("Path = %q", r.Path)
	}
}

func TestProcessCertBytes_classifiesLikeFileScans(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const bundle = "/etc/ssl/certs/ca-certificates.crt"
	r := processCertBytes(makeCert(t, "Ed Root", key, nil, asCA).cert.Raw, bundle, map[string]bool{})
	checkFinding(t, *r, want{"certificate", "Ed25519", 256, "low", true})

	r = processCertBytes(makeCert(t, "EC Root", ecKey(t, elliptic.P384()), nil, asCA).cert.Raw, bundle, map[string]bool{})
	checkFinding(t, *r, want{"certificate", "ECDSA-384", 384, "low", true})

	for oid, name := range map[string]string{"2.16.840.1.101.3.4.4.2": "ML-KEM-768", "2.16.840.1.101.3.4.3.20": "SLH-DSA-SHA2-128s"} {
		der := certWithSPKI(t, spkiDER(t, pkix.AlgorithmIdentifier{Algorithm: oidOf(t, oid)}, make([]byte, 800)))
		r = processCertBytes(der, bundle, map[string]bool{})
		checkFinding(t, *r, want{"certificate", name, 0, "secure", false})
		if r.QuantumThreat != "Post-Quantum Secure" || strings.Contains(r.Explainer, "forge") {
			t.Errorf("%s described as breakable: %s / %s", name, r.QuantumThreat, r.Explainer)
		}
	}
}
