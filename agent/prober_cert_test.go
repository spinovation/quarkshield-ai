package main

import (
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// probeChain serves the given certificates, leaf first, and returns the probe's
// certificate findings.
func probeChain(t *testing.T, chain ...testCert) []AuditResult {
	t.Helper()
	served := tls.Certificate{PrivateKey: chain[0].key}
	for _, c := range chain {
		served.Certificate = append(served.Certificate, c.cert.Raw)
	}
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{served}}
	srv.StartTLS()
	defer srv.Close()
	findings, err := ProbeEndpoint(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	var out []AuditResult
	for _, f := range findings {
		if f.Certificate != nil {
			out = append(out, f)
		}
	}
	if len(out) != len(chain) {
		t.Fatalf("got %d certificate findings, want %d", len(out), len(chain))
	}
	return out
}

func forLoopback(c *x509.Certificate) { c.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1)} }

func TestProbeEndpoint_certificateLabels(t *testing.T) {
	root := makeCert(t, "Root", ecKey(t, elliptic.P256()), nil, asCA)
	// Two CAs may share a name: only the signature says which one is self-signed.
	sameName := makeCert(t, "Root", ecKey(t, elliptic.P256()), &root, asCA)
	leaf := makeCert(t, "app.test", ecKey(t, elliptic.P256()), &sameName, forLoopback)

	for i, f := range probeChain(t, leaf, sameName, root) {
		if want := []string{"app.test (Leaf Cert)", "Root (Intermediate CA 1)", "Root (Root Trust Anchor)"}[i]; f.Name != want {
			t.Errorf("chain[%d] = %q, want %q", i, f.Name, want)
		}
	}
	self := makeCert(t, "self.test", ecKey(t, elliptic.P256()), nil, forLoopback)
	if got := probeChain(t, self)[0].Name; got != "self.test (Self-signed Leaf)" {
		t.Errorf("self-signed non-CA certificate = %q", got)
	}
}

func TestProbeEndpoint_ed25519Leaf(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := probeChain(t, makeCert(t, "ed.test", key, nil, forLoopback))[0]
	checkFinding(t, f, want{"network_probe", "Ed25519", 256, "high", true})
}

// Validity is reported for every served certificate, chain verification on the leaf only.
func TestProbeEndpoint_expiredIntermediate(t *testing.T) {
	root := makeCert(t, "Root", ecKey(t, elliptic.P256()), nil, asCA)
	expired := makeCert(t, "Old CA", ecKey(t, elliptic.P256()), &root, func(c *x509.Certificate) {
		asCA(c)
		c.NotBefore, c.NotAfter = time.Now().AddDate(-2, 0, 0), time.Now().AddDate(-1, 0, 0)
	})
	leaf := makeCert(t, "app.test", ecKey(t, elliptic.P256()), &expired, func(c *x509.Certificate) {
		forLoopback(c)
		c.NotAfter = time.Now().AddDate(1, 0, 0)
	})
	got := probeChain(t, leaf, expired)
	if d := got[0].Description; strings.Contains(d, "EXPIRED on") || !strings.Contains(d, "did not verify") {
		t.Errorf("leaf: %s", d)
	}
	if d := got[1].Description; !strings.Contains(d, "EXPIRED on "+expired.cert.NotAfter.Format("2006-01-02")) || strings.Contains(d, "did not verify") {
		t.Errorf("intermediate: %s", d)
	}
}
