package clm

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// A pretend certificate authority that publishes its certificate and a revocation list.
type crlCA struct {
	t      *testing.T
	key    *ecdsa.PrivateKey
	cert   *x509.Certificate
	srv    *httptest.Server
	mu     sync.Mutex
	served map[string][]byte // path -> body
	number int64
}

func newCRLCA(t *testing.T, name string) *crlCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	ca := &crlCA{t: t, key: key, cert: cert, served: map[string][]byte{"/ca.crt": der}}
	ca.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ca.mu.Lock()
		body, ok := ca.served[r.URL.Path]
		ca.mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(body)
	}))
	t.Cleanup(ca.srv.Close)
	return ca
}

func (ca *crlCA) serve(path string, body []byte) {
	ca.mu.Lock()
	ca.served[path] = body
	ca.mu.Unlock()
}

type leafOptions struct {
	serial   int64
	lists    []string // paths; nil means /list.crl
	noLists  bool
	noIssuer bool
	ocsp     bool
	notAfter time.Time
}

// issue returns a service certificate in PEM form.
func (ca *crlCA) issue(o leafOptions) string {
	ca.t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		ca.t.Fatal(err)
	}
	if o.notAfter.IsZero() {
		o.notAfter = time.Now().Add(12 * time.Hour)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(o.serial), Subject: pkix.Name{CommonName: "shop.example.com"}, DNSNames: []string{"shop.example.com"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: o.notAfter, KeyUsage: x509.KeyUsageDigitalSignature}
	if !o.noLists {
		if o.lists == nil {
			o.lists = []string{"/list.crl"}
		}
		for _, p := range o.lists {
			tmpl.CRLDistributionPoints = append(tmpl.CRLDistributionPoints, ca.srv.URL+p)
		}
	}
	if !o.noIssuer {
		tmpl.IssuingCertificateURL = []string{ca.srv.URL + "/ca.crt"}
	}
	if o.ocsp {
		tmpl.OCSPServer = []string{ca.srv.URL + "/ocsp"}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		ca.t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// list makes a revocation list that holds the given serial numbers.
func (ca *crlCA) list(nextUpdate time.Time, serials ...int64) []byte {
	ca.t.Helper()
	ca.number++
	tmpl := &x509.RevocationList{Number: big.NewInt(ca.number), ThisUpdate: nextUpdate.Add(-24 * time.Hour), NextUpdate: nextUpdate}
	for _, s := range serials {
		tmpl.RevokedCertificateEntries = append(tmpl.RevokedCertificateEntries, x509.RevocationListEntry{SerialNumber: big.NewInt(s), RevocationTime: time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)})
	}
	der, err := x509.CreateRevocationList(rand.Reader, tmpl, ca.cert, ca.key)
	if err != nil {
		ca.t.Fatal(err)
	}
	return der
}

func TestCheckRevocationPublished(t *testing.T) {
	ctx, now := context.Background(), time.Now()
	ca := newCRLCA(t, "Pretend CA")
	other := newCRLCA(t, "Another CA")
	soon := now.Add(6 * time.Hour)
	leaf := ca.issue(leafOptions{serial: 4242})
	want := func(what string, c RevocationCheck, outcome, inMessage string) {
		t.Helper()
		if c.Outcome != outcome || !strings.Contains(c.Message, inMessage) {
			t.Fatalf("%s: got %s (%s), want %s with %q", what, c.Outcome, c.Message, outcome, inMessage)
		}
	}

	// No list is served yet.
	want("no list", CheckRevocationPublished(ctx, leaf, nil, now), RevocationUnavailable, "HTTP status 404")

	// A current list without the certificate.
	ca.serve("/list.crl", ca.list(soon, 7, 8))
	c := CheckRevocationPublished(ctx, leaf, nil, now)
	want("not yet", c, RevocationNotYet, "does not hold the certificate")
	if c.SourceURL != ca.srv.URL+"/list.crl" || c.ListDate.IsZero() {
		t.Fatalf("not yet: %+v", c)
	}

	// The list now holds it. PEM is read as well as DER.
	ca.serve("/list.crl", pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: ca.list(soon, 7, 4242)}))
	c = CheckRevocationPublished(ctx, leaf, nil, now)
	want("confirmed", c, RevocationConfirmed, "")
	if c.SourceURL != ca.srv.URL+"/list.crl" || !c.RevokedAt.Equal(time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)) {
		t.Fatalf("confirmed: %+v", c)
	}
	r := c.Report("ab")
	if r["outcome"] != "confirmed" || r["revoked_at"] != "2026-12-30T10:00:00Z" || r["source_url"] != c.SourceURL || r["fingerprint_sha256"] != "ab" {
		t.Fatalf("report: %v", r)
	}

	// A list that names the serial number but is signed by someone else proves nothing.
	ca.serve("/list.crl", other.list(soon, 4242))
	want("foreign list", CheckRevocationPublished(ctx, leaf, nil, now), RevocationUnavailable, "not signed by the certificate's issuer")

	// A list that ran out says nothing about today, unless it already holds the certificate.
	ca.serve("/list.crl", ca.list(now.Add(-time.Hour), 7))
	want("stale list", CheckRevocationPublished(ctx, leaf, nil, now), RevocationUnavailable, "the list ran out")
	ca.serve("/list.crl", ca.list(now.Add(-time.Hour), 4242))
	want("stale list with the certificate", CheckRevocationPublished(ctx, leaf, nil, now), RevocationConfirmed, "")

	// Not a list at all.
	ca.serve("/list.crl", []byte("<html>moved</html>"))
	want("junk", CheckRevocationPublished(ctx, leaf, nil, now), RevocationUnavailable, "not a revocation list")

	// Two lists: the first is broken, the second answers.
	ca.serve("/list.crl", []byte("junk"))
	ca.serve("/second.crl", ca.list(soon, 5151))
	two := ca.issue(leafOptions{serial: 5151, lists: []string{"/list.crl", "/second.crl"}})
	c = CheckRevocationPublished(ctx, two, nil, now)
	want("second list", c, RevocationConfirmed, "")
	if c.SourceURL != ca.srv.URL+"/second.crl" {
		t.Fatalf("second list: %+v", c)
	}

	// The certificate names no list.
	want("no list named", CheckRevocationPublished(ctx, ca.issue(leafOptions{serial: 9, noLists: true}), nil, now), RevocationNotPublished, "names no revocation list")
	want("OCSP only", CheckRevocationPublished(ctx, ca.issue(leafOptions{serial: 9, noLists: true, ocsp: true}), nil, now), RevocationNotPublished, "OCSP responder, which this build does not query")

	// An expired certificate is not looked up.
	want("expired", CheckRevocationPublished(ctx, leaf, nil, now.Add(13*time.Hour)), RevocationCertExpired, "expired on")

	// The issuer's certificate.
	ca.serve("/list.crl", ca.list(soon, 6000))
	noAIA := ca.issue(leafOptions{serial: 6000, noIssuer: true})
	want("issuer not named", CheckRevocationPublished(ctx, noAIA, nil, now), RevocationUnavailable, "does not say where its issuer's certificate is")
	// ... unless it came with the certificate.
	chain := noAIA + string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw}))
	want("issuer in the chain", CheckRevocationPublished(ctx, chain, nil, now), RevocationConfirmed, "")
	// The address serves a certificate that did not sign this one.
	ca.serve("/ca.crt", other.cert.Raw)
	want("wrong issuer served", CheckRevocationPublished(ctx, ca.issue(leafOptions{serial: 6000}), nil, now), RevocationUnavailable, "did not sign this one")
	ca.serve("/ca.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw}))
	want("issuer in PEM", CheckRevocationPublished(ctx, ca.issue(leafOptions{serial: 6000}), nil, now), RevocationConfirmed, "")

	want("not a certificate", CheckRevocationPublished(ctx, "hello", nil, now), RevocationUnavailable, "")
}

func TestHTTPURLs(t *testing.T) {
	got := httpURLs([]string{"ldap://ca.example/cn=x", "http://ca.example/a.crl", "file:///etc/passwd", "https://ca.example/b.crl", "http://", "://x", "http://ca.example/" + strings.Repeat("a", 500)})
	if strings.Join(got, " ") != "http://ca.example/a.crl https://ca.example/b.crl" {
		t.Fatalf("got %v", got)
	}
}
