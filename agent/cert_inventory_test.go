package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type testCert struct {
	cert *x509.Certificate
	key  crypto.Signer
}

func makeCert(t *testing.T, cn string, key crypto.Signer, issuer *testCert, edit func(*x509.Certificate)) testCert {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn, Organization: []string{"Example"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{cn},
	}
	if edit != nil {
		edit(tmpl)
	}
	parent, signer := tmpl, key
	if issuer != nil {
		parent, signer = issuer.cert, issuer.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, key.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return testCert{c, key}
}

func ecKey(t *testing.T, c elliptic.Curve) crypto.Signer {
	t.Helper()
	k, err := ecdsa.GenerateKey(c, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func asCA(c *x509.Certificate) {
	c.IsCA, c.BasicConstraintsValid, c.KeyUsage = true, true, x509.KeyUsageCertSign
}

func writePEM(t *testing.T, path string, blocks ...*pem.Block) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	var b []byte
	for _, x := range blocks {
		b = append(b, pem.EncodeToMemory(x)...)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func certBlock(c testCert) *pem.Block {
	return &pem.Block{Type: "CERTIFICATE", Bytes: c.cert.Raw}
}

func keyBlock(t *testing.T, c testCert) *pem.Block {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(c.key)
	if err != nil {
		t.Fatal(err)
	}
	return &pem.Block{Type: "PRIVATE KEY", Bytes: der}
}

func TestCertDetail_factsAndMeasuredIssuerKey(t *testing.T) {
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 3072)
	_, edKey, _ := ed25519.GenerateKey(rand.Reader)
	for name, tc := range map[string]struct {
		key  crypto.Signer
		bits int
	}{
		"rsa-3072": {rsaKey, 3072},
		"p256":     {ecKey(t, elliptic.P256()), 256},
		"p384":     {ecKey(t, elliptic.P384()), 384},
		"p521":     {ecKey(t, elliptic.P521()), 521},
		"ed25519":  {edKey, 256},
	} {
		ca := makeCert(t, name+" CA", tc.key, nil, asCA)
		leaf := makeCert(t, "www.example.com", ecKey(t, elliptic.P256()), &ca, func(c *x509.Certificate) {
			c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
			c.PolicyIdentifiers = []asn1.ObjectIdentifier{{2, 23, 140, 1, 2, 1}}
			c.Policies = []x509.OID{mustOID(t, 2, 23, 140, 1, 2, 1)}
		})
		d := newCertDetail(leaf.cert, "/etc/letsencrypt/live/www.example.com/cert.pem")
		if d.SigningKeyBits != tc.bits {
			t.Errorf("%s: signing key bits = %d, want %d", name, d.SigningKeyBits, tc.bits)
		}
		if d.PublicKeyAlgorithm != "ECDSA" || d.PublicKeyBits != 256 || d.IsCA || d.SelfSigned || !d.PublicTLS ||
			d.ManagedBy != "certbot" || strings.Join(d.ExtKeyUsage, ",") != "serverAuth,clientAuth" {
			t.Errorf("%s: wrong facts: %+v", name, d)
		}
		if cd := newCertDetail(ca.cert, ""); !cd.IsCA || !cd.SelfSigned || cd.PublicTLS {
			t.Errorf("%s: wrong CA facts: %+v", name, cd)
		}
	}
}

func mustOID(t *testing.T, v ...uint64) x509.OID {
	t.Helper()
	o, err := x509.OIDFromInts(v)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func TestInventoryDetail_trustStores(t *testing.T) {
	ca := makeCert(t, "Root", ecKey(t, elliptic.P256()), nil, asCA)
	server := makeCert(t, "app.internal", ecKey(t, elliptic.P256()), nil, nil)
	if !newCertDetail(server.cert, "").SelfSigned {
		t.Error("a self-signed server certificate must be marked self-signed")
	}
	for _, tc := range []struct {
		cert testCert
		path string
		kept bool
	}{
		{ca, "/etc/ssl/certs/ISRG_Root_X1.pem", false},
		{ca, "/etc/pki/tls/certs/ca-bundle.crt", false},
		{ca, "/opt/venv/lib/certifi/cacert.pem", false},
		{ca, `Microsoft.PowerShell.Security\Certificate::CurrentUser\Root`, false},
		{server, "/etc/ssl/certs/app.internal.crt", true},
		{server, "/etc/pki/tls/certs/app.internal.crt", true},
		{ca, "/usr/local/share/ca-certificates/corp-root.crt", true},
		{ca, "/etc/pki/ca-trust/source/anchors/corp-root.crt", true},
		{ca, "/etc/nginx/ssl/chain.pem", true},
		{server, `Microsoft.PowerShell.Security\Certificate::LocalMachine\My`, true},
	} {
		if got := inventoryDetail(tc.cert.cert, tc.path) != nil; got != tc.kept {
			t.Errorf("%s: kept = %v, want %v", tc.path, got, tc.kept)
		}
	}
}

// startTLS serves one certificate per name and returns the port.
func startTLS(t *testing.T, byName map[string]testCert, fallback testCert) string {
	t.Helper()
	conv := func(c testCert) *tls.Certificate {
		return &tls.Certificate{Certificate: [][]byte{c.cert.Raw}, PrivateKey: c.key}
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if c, ok := byName[h.ServerName]; ok {
			return conv(c), nil
		}
		return conv(fallback), nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _ = c.(*tls.Conn).Handshake(); c.Close() }()
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	return port
}

func write(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func collect(services []CertService) map[string]CertService {
	for i := range services {
		readServiceFiles(&services[i])
	}
	checkServices(services)
	out := map[string]CertService{}
	for _, s := range services {
		out[strings.Join(s.ServerNames, " ")] = s
	}
	return out
}

func TestNginxServices(t *testing.T) {
	dir := t.TempDir()
	good := makeCert(t, "good.example.com", ecKey(t, elliptic.P256()), nil, nil)
	oldCert := makeCert(t, "stale.example.com", ecKey(t, elliptic.P256()), nil, nil)
	newCert := makeCert(t, "stale.example.com", ecKey(t, elliptic.P256()), nil, nil)
	def := makeCert(t, "default", ecKey(t, elliptic.P256()), nil, nil)
	port := startTLS(t, map[string]testCert{"good.example.com": good, "stale.example.com": oldCert}, def)

	writePEM(t, dir+"/ssl/good.pem", certBlock(good))
	writePEM(t, dir+"/ssl/good.key", keyBlock(t, good))
	writePEM(t, dir+"/ssl/stale.pem", certBlock(newCert)) // renewed on disk, old one still served
	writePEM(t, dir+"/ssl/stale.key", keyBlock(t, good))  // and the wrong key
	writePEM(t, dir+"/ssl/default.pem", certBlock(def))
	write(t, dir+"/nginx.conf", `
# comment with { braces ; and "quotes
events { worker_connections 10; }
http {
    log_format main '$remote_addr "{;}" $status';
    ssl_certificate ssl/default.pem;
    include conf.d/*.conf;
    server { listen 80; server_name plain.example.com; }
}`)
	write(t, dir+"/conf.d/a.conf", `
server { listen `+port+` ssl default_server; server_name _; }
server {
    listen `+port+`;   # ssl comes from the block above, as in nginx
    listen [::]:`+port+` ssl;
    server_name good.example.com www.good.example.com;
    ssl_certificate ssl/good.pem; ssl_certificate_key "ssl/good.key";
    location / { content_by_lua_block { local s = "don't }" if x then { } end } return 200; }
}`)
	write(t, dir+"/conf.d/b.conf", `
server { listen `+port+` ssl; server_name stale.example.com; ssl_certificate ssl/stale.pem; ssl_certificate_key ssl/stale.key; }
server { listen `+port+` ssl; server_name good.example.com; ssl_certificate ssl/stale.pem; }
server { listen `+port+` ssl; server_name *.wild.example.com; ssl_certificate ssl/stale.pem; }
server { listen `+port+` ssl; server_name missing.example.com; ssl_certificate ssl/none.pem; }
server { listen `+port+` ssl; server_name var.example.com; ssl_certificate /etc/ssl/$ssl_server_name.pem; }`)

	services := nginxServices([]string{dir + "/nginx.conf"})
	got := collect(services)

	s := got["good.example.com www.good.example.com"]
	if s.LiveCheck != "match" || s.KeyMatch != "match" || s.Listener != "*:"+port || s.CertPath != dir+"/ssl/good.pem" || s.ConfigPath != dir+"/conf.d/a.conf" {
		t.Errorf("good site: %+v", s)
	}
	s = got["stale.example.com"]
	if s.LiveCheck != "different" || s.KeyMatch != "mismatch" || s.Served == nil || s.Served.SHA256 != newCertDetail(oldCert.cert, "").SHA256 {
		t.Errorf("renewed but not reloaded: %+v", s)
	}
	if s = got["_"]; s.LiveCheck != "match" {
		t.Errorf("default site with an inherited certificate: %+v", s)
	}
	// nginx ignores the second site with a repeated name, and answers a pattern or an
	// unknown name with another site: none of these may be reported as "different".
	if s = got["good.example.com"]; s.LiveCheck != "not_checked" {
		t.Errorf("duplicate name: %+v", s)
	}
	if s = got["*.wild.example.com"]; s.LiveCheck != "not_checked" {
		t.Errorf("wildcard: %+v", s)
	}
	if s = got["missing.example.com"]; s.Certificate != nil || s.CertPath == "" {
		t.Errorf("missing file: %+v", s)
	}
	if len(services) != 6 {
		t.Errorf("got %d services, want 6 (one per TLS site, none for plain HTTP or variable paths)", len(services))
	}
	for _, s := range services {
		if b, _ := json.Marshal(s); strings.Contains(string(b), "PRIVATE") {
			t.Error("key material in the report")
		}
	}
}

func TestNginxServices_rsaAndEcdsaPair(t *testing.T) {
	dir := t.TempDir()
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	r := makeCert(t, "dual.example.com", rk, nil, nil)
	e := makeCert(t, "dual.example.com", ecKey(t, elliptic.P256()), nil, nil)
	port := startTLS(t, nil, e)
	writePEM(t, dir+"/r.pem", certBlock(r))
	writePEM(t, dir+"/e.pem", certBlock(e))
	write(t, dir+"/nginx.conf", `http { server { listen `+port+` ssl; server_name dual.example.com; ssl_certificate r.pem; ssl_certificate e.pem; } }`)
	services := nginxServices([]string{dir + "/nginx.conf"})
	for i := range services {
		readServiceFiles(&services[i])
	}
	checkServices(services)
	if len(services) != 2 || services[0].LiveCheck != "not_checked" || services[1].LiveCheck != "match" {
		t.Errorf("only the certificate that was served is confirmed, the other is not a difference: %+v", services)
	}
}

func TestApacheServices(t *testing.T) {
	dir := t.TempDir()
	a := makeCert(t, "a.example.com", ecKey(t, elliptic.P256()), nil, nil)
	port := startTLS(t, map[string]testCert{"a.example.com": a}, a)
	writePEM(t, dir+"/certs/a.pem", certBlock(a), keyBlock(t, a)) // combined file, no key directive
	write(t, dir+"/apache2.conf", `
Define CERTS "`+dir+`/certs"
IncludeOptional sites-enabled/*.conf
<VirtualHost *:80>
  ServerName plain.example.com
</VirtualHost>`)
	write(t, dir+"/sites-enabled/a.conf", `
<IfModule mod_ssl.c>
<VirtualHost _default_:`+port+` [::]:`+port+`>
  ServerName https://a.example.com:443
  ServerAlias www.a.example.com \
     alt.a.example.com
  SSLEngine on
  SSLCertificateFile ${CERTS}/a.pem
</VirtualHost>
<VirtualHost 203.0.113.9:`+port+`>
  ServerName elsewhere.example.com
  SSLEngine on
  SSLCertificateFile ${CERTS}/a.pem
</VirtualHost>
<VirtualHost *:`+port+`>
  ServerName off.example.com
  SSLEngine off
  SSLCertificateFile ${CERTS}/a.pem
</VirtualHost>
</IfModule>`)
	services := apacheServices([]string{dir + "/apache2.conf"})
	got := collect(services)
	s := got["a.example.com www.a.example.com alt.a.example.com"]
	if s.LiveCheck != "match" || s.KeyMatch != "match" || s.Listener != "*:"+port {
		t.Errorf("site: %+v", s)
	}
	// An address that is not on this host is never contacted.
	if s = got["elsewhere.example.com"]; s.LiveCheck != "not_checked" {
		t.Errorf("remote address: %+v", s)
	}
	if len(services) != 2 {
		t.Errorf("got %d services, want 2", len(services))
	}
}

func TestIncludeLoopAndMissingConfigEnd(t *testing.T) {
	dir := t.TempDir()
	write(t, dir+"/nginx.conf", `http { include nginx.conf; include *.conf; `)
	write(t, dir+"/httpd.conf", "Include httpd.conf\nInclude *.conf\n")
	if n := len(nginxServices([]string{dir + "/nginx.conf", dir + "/absent.conf"})); n != 0 {
		t.Errorf("nginx: %d", n)
	}
	if n := len(apacheServices([]string{dir + "/httpd.conf"})); n != 0 {
		t.Errorf("apache: %d", n)
	}
}

func TestNormalizeListener(t *testing.T) {
	for in, want := range map[string]string{
		"443": "*:443", "*:443": "*:443", "0.0.0.0:443": "*:443", "[::]:443": "*:443", "_default_:443": "*:443",
		"10.0.0.5:8443": "10.0.0.5:8443", "[2001:db8::1]:443": "[2001:db8::1]:443", "10.0.0.5": "10.0.0.5:80",
		"unix:/run/x.sock": "", "*:*": "*:80", "host:abc": "",
	} {
		if got := normalizeListener(in, "80"); got != want {
			t.Errorf("%q = %q, want %q", in, got, want)
		}
	}
}

func TestCertInventoryFor_probeOnlyUpload(t *testing.T) {
	if certInventoryFor([]AuditResult{{Type: "network_probe"}}) != nil {
		t.Error("a probe-only upload must not replace the host's certificates")
	}
	if certInventoryFor([]AuditResult{{Type: "network_probe"}, {Type: "config"}}) == nil {
		t.Error("a scan upload must carry the inventory")
	}
}

func TestAuditPEMBundle_carriesCertificateDetail(t *testing.T) {
	c := makeCert(t, "x.example.com", ecKey(t, elliptic.P256()), nil, nil)
	pemText := string(pem.EncodeToMemory(certBlock(c))) + string(pem.EncodeToMemory(keyBlock(t, c)))
	r := AuditPEMBundle(pemText, "x.pem", "/srv/x.pem")
	if len(r) != 2 || r[0].Certificate == nil || r[0].Certificate.Location != "/srv/x.pem" || r[1].Certificate != nil {
		t.Errorf("unexpected: %+v", r)
	}
}
