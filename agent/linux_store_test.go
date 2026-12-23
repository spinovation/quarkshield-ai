//go:build linux

package main

import (
	"crypto/elliptic"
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
