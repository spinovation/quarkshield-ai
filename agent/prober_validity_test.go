package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestProbeEndpoint_surfacesCertificateProblems(t *testing.T) {
	now := time.Now()
	day := 24 * time.Hour
	date := func(tm time.Time) string { return tm.UTC().Format("2006-01-02") }
	cases := []struct {
		label               string
		notBefore, notAfter time.Time
		ip                  string
		want, notWant       []string
	}{
		{"expired", now.Add(-60 * day), now.Add(-10 * day), "127.0.0.1",
			[]string{"EXPIRED on " + date(now.Add(-10*day)), "did not verify", "self-signed"}, []string{"expires soon"}},
		{"near expiry", now.Add(-day), now.Add(5 * day), "127.0.0.1",
			[]string{"expires soon, on " + date(now.Add(5*day)), "self-signed"}, []string{"EXPIRED"}},
		{"valid self-signed", now.Add(-day), now.Add(200 * day), "127.0.0.1",
			[]string{"did not verify", "self-signed"}, []string{"EXPIRED", "expires soon", "not valid until", "hostname mismatch"}},
		{"not yet valid", now.Add(10 * day), now.Add(200 * day), "127.0.0.1",
			[]string{"not valid until " + date(now.Add(10*day))}, []string{"EXPIRED on", "expires soon"}},
		{"wrong host", now.Add(-day), now.Add(200 * day), "192.0.2.1",
			[]string{"hostname mismatch", "self-signed"}, []string{"EXPIRED"}},
	}
	for _, c := range cases {
		t.Run(c.label, func(t *testing.T) {
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			tpl := &x509.Certificate{
				SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "probe.test"},
				NotBefore: c.notBefore, NotAfter: c.notAfter,
				IPAddresses: []net.IP{net.ParseIP(c.ip)},
				KeyUsage:    x509.KeyUsageDigitalSignature,
				ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			}
			der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
			if err != nil {
				t.Fatal(err)
			}
			srv := httptest.NewUnstartedServer(http.NotFoundHandler())
			srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
			srv.StartTLS()
			defer srv.Close()

			findings, err := ProbeEndpoint(srv.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			var leaf *AuditResult
			for i := range findings {
				if findings[i].Certificate != nil {
					leaf = &findings[i]
					break
				}
			}
			if leaf == nil {
				t.Fatal("no certificate finding")
			}
			assertPlan(t, leaf.Description, c.want, c.notWant)
			if leaf.RiskLevel != "high" {
				t.Errorf("risk level changed to %q", leaf.RiskLevel)
			}
		})
	}
}

func TestCertNotes_trustedCurrentCertificateHasNone(t *testing.T) {
	now := time.Now()
	cert := &x509.Certificate{NotBefore: now.Add(-time.Hour), NotAfter: now.Add(90 * 24 * time.Hour)}
	if got := probeCertNotes(cert, nil, "example.com", now); got != "" {
		t.Errorf("got %q", got)
	}
	cert.NotAfter = now.Add(30*24*time.Hour + time.Hour)
	if got := probeCertNotes(cert, nil, "example.com", now); strings.Contains(got, "expires soon") {
		t.Errorf("over 30 days: got %q", got)
	}
}
