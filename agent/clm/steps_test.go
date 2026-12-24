package clm

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"quarkshield-scanner/clm/clmtest"
)

// stepGrant is a grant for the pretend CA.
func stepGrant(t *testing.T, ca *clmtest.FakeCA, change func(map[string]interface{})) *Grant {
	t.Helper()
	m := goodGrant()
	m["names"] = []interface{}{"portal.example.com", "*.apps.example.com"}
	dir := "https://acme.invalid/directory"
	if ca != nil {
		dir = ca.DirectoryURL()
	}
	m["ca"] = map[string]interface{}{"connector": "pretend-ca", "directory_url": dir, "backup_connector": nil}
	if change != nil {
		change(m)
	}
	g, err := ParseGrant(must(t, m))
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func stepJob(step string) *Job {
	return &Job{JobID: "job_0123456789abcdef0123", BindingID: "bnd_web04_portal", GrantID: "grt_01", GrantVersion: 3,
		Kind: "certificate", Step: step, Trigger: "manual", LeaseExpiresAt: time.Now().Add(10 * time.Minute)}
}

// runnerDir writes a runner configuration that points at the pretend CA.
func runnerDir(t *testing.T, ca *clmtest.FakeCA, change func(*ConnectorConfig)) string {
	t.Helper()
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	conn := &ConnectorConfig{DirectoryURL: ca.DirectoryURL(), TermsAgreed: true, ContactEmail: "ops@example.com",
		CABundleFile: write("ca.pem", ca.TLSRootPEM()),
		DNS:          DNSConfig{Provider: "cloudflare", ZoneID: ca.ZoneID, TokenFile: write("dns.token", []byte(ca.Token+"\n")), APIBase: ca.DNSAPIBase()}}
	if change != nil {
		change(conn)
	}
	out, _ := json.Marshal(RunnerConfig{Connectors: map[string]*ConnectorConfig{"pretend-ca": conn}})
	write("runner.json", out)
	return dir
}

func stepCode(err error) string {
	var se *StepError
	if errors.As(err, &se) {
		return se.Code
	}
	return ""
}

func TestProfilesAndCSR(t *testing.T) {
	for profile, want := range map[string]string{ProfilePublicDefault: "P-256", ProfilePublicP384: "P-384", ProfilePublicRSA: "RSA"} {
		g := stepGrant(t, nil, func(m map[string]interface{}) { m["crypto_profile"] = profile })
		key, err := GenerateCertKey(profile)
		if err != nil {
			t.Fatalf("%s: %v", profile, err)
		}
		switch k := key.Public().(type) {
		case *ecdsa.PublicKey:
			if k.Curve.Params().Name != want {
				t.Fatalf("%s: got curve %s", profile, k.Curve.Params().Name)
			}
		case *rsa.PublicKey:
			if want != "RSA" || k.N.BitLen() != 3072 {
				t.Fatalf("%s: got RSA %d", profile, k.N.BitLen())
			}
		}
		csrPEM, err := BuildCSR(key, g)
		if err != nil {
			t.Fatalf("%s: %v", profile, err)
		}
		if _, err := CheckCSR(string(csrPEM), g); err != nil {
			t.Fatalf("%s: own request refused: %v", profile, err)
		}
		// The same request under a grant with another profile is refused.
		other := stepGrant(t, nil, func(m map[string]interface{}) {
			m["crypto_profile"] = map[bool]string{true: ProfilePublicP384, false: ProfilePublicDefault}[profile == ProfilePublicDefault]
		})
		if _, err := CheckCSR(string(csrPEM), other); err == nil {
			t.Fatalf("%s: a key of the wrong profile was accepted", profile)
		}
		// The key file round-trips.
		kp, _ := MarshalKeyPEM(key)
		if back, err := ParseKeyPEM(kp); err != nil || !publicKeysEqual(back.Public(), key.Public()) {
			t.Fatalf("%s: key file did not round-trip: %v", profile, err)
		}
	}
	for _, profile := range []string{ProfilePrivatePQC, ProfilePrivateCNSA2, "made-up"} {
		if _, err := GenerateCertKey(profile); err == nil {
			t.Fatalf("%s: a key was created for a profile this build cannot honor", profile)
		}
	}
}

func TestCheckCSRRefusals(t *testing.T) {
	g := stepGrant(t, nil, nil)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	make := func(tmpl *x509.CertificateRequest) string {
		der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
	}
	good := []string{"portal.example.com", "*.apps.example.com"}
	cases := map[string]struct {
		pem  string
		want string
	}{
		"extra name":    {make(&x509.CertificateRequest{DNSNames: append(append([]string{}, good...), "evil.example.net")}), "allows exactly"},
		"missing name":  {make(&x509.CertificateRequest{DNSNames: good[:1]}), "allows exactly"},
		"other name":    {make(&x509.CertificateRequest{DNSNames: []string{"portal.example.com", "*.example.com"}}), "allows exactly"},
		"repeated name": {make(&x509.CertificateRequest{DNSNames: []string{"portal.example.com", "portal.example.com"}}), "allows exactly"},
		"ip address":    {make(&x509.CertificateRequest{DNSNames: good, IPAddresses: []net.IP{net.ParseIP("10.0.0.1")}}), "address, email or URI"},
		"email":         {make(&x509.CertificateRequest{DNSNames: good, EmailAddresses: []string{"a@example.com"}}), "address, email or URI"},
		"wrong cn":      {make(&x509.CertificateRequest{DNSNames: good, Subject: pkix.Name{CommonName: "evil.example.net"}}), "common name"},
		"ca extension":  {make(&x509.CertificateRequest{DNSNames: good, ExtraExtensions: []pkix.Extension{{Id: []int{2, 5, 29, 19}, Critical: true, Value: []byte{0x30, 0x03, 0x01, 0x01, 0xff}}}}), "extension"},
		"not a request": {"-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----\n", "not one PEM certificate request"},
		"two requests":  {make(&x509.CertificateRequest{DNSNames: good}) + make(&x509.CertificateRequest{DNSNames: good}), "not one PEM certificate request"},
		"empty":         {"", "not one PEM certificate request"},
	}
	for name, c := range cases {
		if _, err := CheckCSR(c.pem, g); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want a refusal with %q", name, err, c.want)
		}
	}
	// A request whose signature was made by another key.
	okPEM := make(&x509.CertificateRequest{DNSNames: good})
	block, _ := pem.Decode([]byte(okPEM))
	block.Bytes[len(block.Bytes)-5] ^= 0x01
	if _, err := CheckCSR(string(pem.EncodeToMemory(block)), g); err == nil {
		t.Error("a request with a broken signature was accepted")
	}
	if _, err := CheckCSR(okPEM, g); err != nil {
		t.Errorf("the good request was refused: %v", err)
	}
}

func TestHelperKeyStaysAndIsReused(t *testing.T) {
	g := stepGrant(t, nil, nil)
	dir := t.TempDir()
	j := stepJob("GENERATE_KEY_AND_CSR")
	first, err := GenerateKeyAndCSR(dir, j, g)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(first, "PRIVATE") {
		t.Fatal("the signing request holds private key text")
	}
	keyPath := filepath.Join(PendingDir(dir, j), "key.pem")
	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("the key file has mode %v", info.Mode().Perm())
	}
	csr1, _ := CheckCSR(first, g)
	// Running the step again (the report was lost) gives a request for the same key.
	second, err := GenerateKeyAndCSR(dir, j, g)
	if err != nil {
		t.Fatal(err)
	}
	csr2, _ := CheckCSR(second, g)
	if !publicKeysEqual(csr1.PublicKey, csr2.PublicKey) {
		t.Fatal("a second run of the step made a different key")
	}
	// Another job gets another key.
	j2 := stepJob("GENERATE_KEY_AND_CSR")
	j2.JobID = "job_ffffffffffffffffffff"
	third, _ := GenerateKeyAndCSR(dir, j2, g)
	csr3, _ := CheckCSR(third, g)
	if publicKeysEqual(csr1.PublicKey, csr3.PublicKey) {
		t.Fatal("two jobs share one key")
	}
	// A profile this build cannot honor fails with the reason, and no key is written.
	pq := stepGrant(t, nil, func(m map[string]interface{}) { m["crypto_profile"] = ProfilePrivatePQC })
	j3 := stepJob("GENERATE_KEY_AND_CSR")
	j3.JobID = "job_eeeeeeeeeeeeeeeeeeee"
	if _, err := GenerateKeyAndCSR(dir, j3, pq); stepCode(err) != "profile_not_supported" {
		t.Fatalf("got %v", err)
	}
	if _, err := os.Stat(PendingDir(dir, j3)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a directory was made for a job that was refused")
	}
}

func TestOrderFromPretendCA(t *testing.T) {
	ca := clmtest.NewFakeCA()
	defer ca.Close()
	ca.BadNonceOnce = true
	ca.PendingPolls = 2
	g := stepGrant(t, ca, nil)
	helperDir := t.TempDir()
	csrPEM, err := GenerateKeyAndCSR(helperDir, stepJob("GENERATE_KEY_AND_CSR"), g)
	if err != nil {
		t.Fatal(err)
	}
	dir := runnerDir(t, ca, nil)
	var stages []string
	opt := OrderOptions{Resolver: ca.Resolver(), PollInterval: 5 * time.Millisecond, Progress: func(s string) { stages = append(stages, s) }}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	issued, err := Order(ctx, dir, stepJob("ORDER"), g, csrPEM, opt)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(issued.Leaf.DNSNames, ","); got != "portal.example.com,*.apps.example.com" {
		t.Fatalf("names: %s", got)
	}
	if strings.Count(issued.ChainPEM, "BEGIN CERTIFICATE") != 2 || len(issued.FingerprintSHA256) != 64 {
		t.Fatal("the chain is not leaf plus issuing CA")
	}
	if len(stages) == 0 || stages[0] != "order placed" {
		t.Fatalf("progress: %v", stages)
	}
	// The helper accepts the chain for the key it holds.
	keyPEM, _ := os.ReadFile(filepath.Join(PendingDir(helperDir, stepJob("ORDER")), "key.pem"))
	key, _ := ParseKeyPEM(keyPEM)
	if _, err := CheckIssued(issued.ChainPEM, g, key.Public(), time.Now()); err != nil {
		t.Fatalf("the helper's check refused the chain: %v", err)
	}
	// Every TXT record was removed, and nothing is left published.
	if ca.TXTCreated != 2 || ca.TXTDeleted != 2 || len(ca.TXT("_acme-challenge.portal.example.com")) != 0 {
		t.Fatalf("TXT records: created %d, deleted %d", ca.TXTCreated, ca.TXTDeleted)
	}
	// The account key was written for the owner only and is used again next time.
	acct := filepath.Join(dir, "acme", "pretend-ca.account.key")
	if info, err := os.Stat(acct); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("account key file: %v", err)
	}
	before, _ := os.ReadFile(acct)
	if _, err := Order(ctx, dir, stepJob("ORDER"), g, csrPEM, opt); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(acct)
	if string(before) != string(after) || ca.Issued != 2 {
		t.Fatal("the second order did not reuse the account key")
	}
}

func TestOrderFollowsDelegatedChallengeZone(t *testing.T) {
	ca := clmtest.NewFakeCA()
	defer ca.Close()
	ca.CNAMEs["_acme-challenge.portal.example.com"] = "portal.acme-proof.example.net"
	g := stepGrant(t, ca, func(m map[string]interface{}) { m["names"] = []interface{}{"portal.example.com"} })
	csrPEM, _ := GenerateKeyAndCSR(t.TempDir(), stepJob("GENERATE_KEY_AND_CSR"), g)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if _, err := Order(ctx, runnerDir(t, ca, nil), stepJob("ORDER"), g, csrPEM, OrderOptions{Resolver: ca.Resolver(), PollInterval: 5 * time.Millisecond}); err != nil {
		t.Fatal(err)
	}
	if ca.TXTCreated != 1 || ca.TXTDeleted != 1 {
		t.Fatalf("TXT records: created %d, deleted %d", ca.TXTCreated, ca.TXTDeleted)
	}
}

func TestOrderRefusals(t *testing.T) {
	type tc struct {
		name    string
		ca      func(*clmtest.FakeCA)
		grant   func(map[string]interface{})
		conn    func(*ConnectorConfig)
		csr     func(good string, g *Grant) string
		code    string
		retry   bool
		orders  int
		message string
	}
	wrongCSR := func(names ...string) func(string, *Grant) string {
		return func(string, *Grant) string {
			key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			der, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: names}, key)
			return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
		}
	}
	cases := []tc{
		{name: "request with a name outside the grant", csr: wrongCSR("portal.example.com", "*.apps.example.com", "evil.example.net"), code: "csr_not_as_granted"},
		{name: "request for fewer names", csr: wrongCSR("portal.example.com"), code: "csr_not_as_granted"},
		{name: "connector the runner does not have", grant: func(m map[string]interface{}) { m["ca"].(map[string]interface{})["connector"] = "other-ca" }, code: "connector_unknown"},
		{name: "connector pointing at another CA", conn: func(c *ConnectorConfig) { c.DirectoryURL = "https://ca.example.net/directory" }, code: "connector_mismatch"},
		{name: "terms not accepted", conn: func(c *ConnectorConfig) { c.TermsAgreed = false }, code: "terms_not_accepted"},
		{name: "DNS token file missing", conn: func(c *ConnectorConfig) { c.DNS.TokenFile = "/nonexistent/token" }, code: "dns_credential"},
		{name: "DNS token wrong", ca: func(ca *clmtest.FakeCA) { ca.Token = "another-token" }, code: "order_failed", orders: 1, message: "Invalid access token"},
		{name: "rate limited", ca: func(ca *clmtest.FakeCA) { ca.RateLimit = true }, code: "ca_rate_limited", retry: true},
		{name: "record never visible", ca: func(ca *clmtest.FakeCA) { ca.HideTXT = true }, conn: func(c *ConnectorConfig) { c.DNSWaitSeconds = 1 }, code: "ca_dns", retry: true, orders: 1},
		{name: "CA adds a name", ca: func(ca *clmtest.FakeCA) { ca.ExtraName = "evil.example.net" }, code: "certificate_not_as_granted", orders: 1, message: "evil.example.net"},
		{name: "CA issues for another key", ca: func(ca *clmtest.FakeCA) { ca.WrongKey = true }, code: "certificate_not_as_granted", orders: 1, message: "different key"},
		{name: "CA refuses the name", grant: func(m map[string]interface{}) {
			m["names"] = []interface{}{"portal.example.invalid"}
			m["target"].(map[string]interface{})["verify"].(map[string]interface{})["sni"] = "portal.example.invalid"
		}, code: "ca_rejected_identifier"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ca := clmtest.NewFakeCA()
			defer ca.Close()
			g := stepGrant(t, ca, c.grant)
			dir := runnerDir(t, ca, c.conn)
			if c.ca != nil {
				c.ca(ca)
			}
			csrPEM, err := GenerateKeyAndCSR(t.TempDir(), stepJob("GENERATE_KEY_AND_CSR"), g)
			if err != nil {
				t.Fatal(err)
			}
			if c.csr != nil {
				csrPEM = c.csr(csrPEM, g)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			issued, err := Order(ctx, dir, stepJob("ORDER"), g, csrPEM, OrderOptions{Resolver: ca.Resolver(), PollInterval: 5 * time.Millisecond})
			if err == nil || issued != nil {
				t.Fatal("the order went through")
			}
			var se *StepError
			if !errors.As(err, &se) || se.Code != c.code || se.Retry != c.retry {
				t.Fatalf("got %#v (%v), want code %s retry %v", se, err, c.code, c.retry)
			}
			if c.message != "" && !strings.Contains(err.Error(), c.message) {
				t.Fatalf("message %q does not say %q", err.Error(), c.message)
			}
			if ca.OrdersPlaced != c.orders {
				t.Fatalf("orders placed at the CA: %d, want %d", ca.OrdersPlaced, c.orders)
			}
			if c.name == "rate limited" && se.RetryAfter != 120*time.Second {
				t.Fatalf("retry after %s", se.RetryAfter)
			}
			if strings.Contains(err.Error(), ca.Token) || strings.Contains(err.Error(), "test-dns-token") {
				t.Fatal("the error text holds the DNS token")
			}
			if ca.TXTCreated != ca.TXTDeleted {
				t.Fatalf("a TXT record was left behind: created %d, deleted %d", ca.TXTCreated, ca.TXTDeleted)
			}
		})
	}
}

func TestRunnerConfigIsStrict(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "runner.json")
	good := `{"connectors":{"le":{"directory_url":"https://acme.example/dir","terms_agreed":true,"dns":{"provider":"cloudflare","zone_id":"` + strings.Repeat("0a", 16) + `","token_file":"/etc/t"}}}}`
	bad := []string{
		`{}`, `{"connectors":{}}`, `not json`,
		strings.Replace(good, `"terms_agreed":true`, `"terms_agreed":true,"terms_agred":true`, 1),
		strings.Replace(good, `https://acme.example/dir`, `http://acme.example/dir`, 1),
		strings.Replace(good, `"cloudflare"`, `"route53"`, 1),
		strings.Replace(good, strings.Repeat("0a", 16), "zone", 1),
		strings.Replace(good, `"/etc/t"`, `""`, 1),
		strings.Replace(good, `"le"`, `"LE prod"`, 1),
		strings.Replace(good, `"terms_agreed":true`, `"terms_agreed":true,"dns_check":"skip"`, 1),
	}
	for _, text := range bad {
		_ = os.WriteFile(path, []byte(text), 0o600)
		if _, err := LoadRunnerConfig(path); err == nil {
			t.Errorf("accepted: %s", text)
		}
	}
	_ = os.WriteFile(path, []byte(good), 0o600)
	if _, err := LoadRunnerConfig(path); err != nil {
		t.Fatalf("the good configuration was refused: %v", err)
	}
	// A credential file other users can read is refused.
	tok := filepath.Join(dir, "token")
	_ = os.WriteFile(tok, []byte("secret\n"), 0o644)
	if _, err := readSecretFile(tok); err == nil {
		t.Fatal("a world-readable token file was accepted")
	}
}
