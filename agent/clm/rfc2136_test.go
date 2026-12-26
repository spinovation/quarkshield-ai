package clm

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"quarkshield-scanner/clm/clmtest"
)

func updaterFor(ca *clmtest.FakeCA, addr string) *RFC2136 {
	return &RFC2136{Server: addr, Zone: ca.Update.Zone, KeyName: ca.Update.KeyName, Algorithm: ca.Update.Algorithm,
		Secret: ca.Update.Secret, Timeout: 5 * time.Second}
}

// An update adds or removes one value and leaves the others at the name alone.
func TestRFC2136AddsAndRemovesOneValue(t *testing.T) {
	for _, alg := range []string{"hmac-sha256", "hmac-sha512"} {
		t.Run(alg, func(t *testing.T) {
			ca := clmtest.NewFakeCA()
			defer ca.Close()
			ca.Update.Algorithm = alg
			r := updaterFor(ca, ca.StartUpdateServer())
			r.Algorithm, r.Zone, r.KeyName, r.Secret = alg, ca.Update.Zone, ca.Update.KeyName, ca.Update.Secret
			ctx := context.Background()
			const name = "_acme-challenge.portal.example.com"
			ca.SeedUpdateTXT(name, "someone-elses-value")
			for _, v := range []string{"first", "second", "second"} { // the repeat is a run cut short
				if err := r.Present(ctx, name, v); err != nil {
					t.Fatal(err)
				}
			}
			if got := strings.Join(ca.TXT(name), ","); got != "first,second,someone-elses-value" {
				t.Fatalf("after presenting: %s", got)
			}
			for _, v := range []string{"first", "second", "never-there"} {
				if err := r.CleanUp(ctx, name, v); err != nil {
					t.Fatal(err)
				}
			}
			if got := strings.Join(ca.TXT(name), ","); got != "someone-elses-value" {
				t.Fatalf("after cleaning up: %s", got)
			}
			if ca.TXTCreated != 2 || ca.TXTDeleted != 2 || ca.Update.Updates != 6 {
				t.Fatalf("created %d, deleted %d, updates %d", ca.TXTCreated, ca.TXTDeleted, ca.Update.Updates)
			}
		})
	}
}

func TestRFC2136Refusals(t *testing.T) {
	cases := []struct {
		name   string
		server func(*clmtest.FakeCA)
		client func(*RFC2136)
		fqdn   string
		want   string
	}{
		{"wrong secret", nil, func(r *RFC2136) { r.Secret = []byte("another-secret-0123456789") }, "", "BADSIG"},
		{"unknown key name", nil, func(r *RFC2136) { r.KeyName = "other.keys.example.com" }, "", "BADKEY"},
		{"another algorithm", nil, func(r *RFC2136) { r.Algorithm = "hmac-sha384" }, "", "BADKEY"},
		{"clock ten minutes off", nil, func(r *RFC2136) { r.Now = func() time.Time { return time.Now().Add(10 * time.Minute) } }, "", "BADTIME"},
		{"the server's policy refuses", func(ca *clmtest.FakeCA) { ca.Update.Refuse = true }, nil, "", "REFUSED"},
		{"name outside the zone", nil, nil, "_acme-challenge.portal.example.net", "is not in the zone"},
		{"another zone on the server", nil, func(r *RFC2136) { r.Zone = "example.net" }, "_acme-challenge.portal.example.net", "NOTZONE"},
		{"reply without a signature", func(ca *clmtest.FakeCA) { ca.Update.Unsigned = true }, nil, "", "not signed"},
		{"reply with a wrong signature", func(ca *clmtest.FakeCA) { ca.Update.BadMAC = true }, nil, "", "signature on the DNS server's reply is wrong"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ca := clmtest.NewFakeCA()
			defer ca.Close()
			addr := ca.StartUpdateServer()
			if c.server != nil {
				c.server(ca)
			}
			r := updaterFor(ca, addr)
			if c.client != nil {
				c.client(r)
			}
			fqdn := c.fqdn
			if fqdn == "" {
				fqdn = "_acme-challenge.portal.example.com"
			}
			err := r.Present(context.Background(), fqdn, "value")
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want an error with %q", err, c.want)
			}
			if strings.Contains(err.Error(), string(ca.Update.Secret)) || strings.Contains(err.Error(), base64.StdEncoding.EncodeToString(ca.Update.Secret)) {
				t.Fatal("the error holds the secret")
			}
			// A refused update changes nothing. (An accepted one whose answer cannot be
			// trusted is reported as failed, though the server did apply it.)
			if c.server == nil && len(ca.TXT(fqdn)) != 0 {
				t.Fatal("a refused update changed the zone")
			}
		})
	}
	// A server that is not there is reported, not waited on for ever.
	r := &RFC2136{Server: "127.0.0.1:1", Zone: "example.com", KeyName: "k.example.com", Secret: []byte("0123456789abcdef"), Timeout: 2 * time.Second}
	if err := r.Present(context.Background(), "_acme-challenge.example.com", "v"); err == nil || !strings.Contains(err.Error(), "could not be reached") {
		t.Fatalf("got %v", err)
	}
}

func TestOrderThroughRFC2136(t *testing.T) {
	ca := clmtest.NewFakeCA()
	defer ca.Close()
	addr := ca.StartUpdateServer()
	g := stepGrant(t, ca, nil)
	csrPEM, err := GenerateKeyAndCSR(t.TempDir(), stepJob("GENERATE_KEY_AND_CSR"), g)
	if err != nil {
		t.Fatal(err)
	}
	ca.SeedUpdateTXT("_acme-challenge.portal.example.com", "someone-elses-value")
	var secretFile string
	dir := runnerDir(t, ca, func(c *ConnectorConfig) {
		secretFile = filepath.Join(filepath.Dir(c.CABundleFile), "tsig.secret")
		c.DNS = DNSConfig{Provider: "rfc2136", Zone: "example.com", Server: addr, TSIGKeyName: ca.Update.KeyName, TSIGSecretFile: secretFile}
	})
	if err := os.WriteFile(secretFile, []byte(base64.StdEncoding.EncodeToString(ca.Update.Secret)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	opt := OrderOptions{Resolver: ca.Resolver(), PollInterval: 5 * time.Millisecond}
	issued, err := Order(ctx, dir, stepJob("ORDER"), g, csrPEM, opt)
	if err != nil {
		t.Fatal(err)
	}
	if len(issued.Leaf.DNSNames) != 2 || ca.Issued != 1 || ca.TXTCreated != 2 || ca.TXTDeleted != 2 {
		t.Fatalf("names %v, created %d, deleted %d", issued.Leaf.DNSNames, ca.TXTCreated, ca.TXTDeleted)
	}
	if got := strings.Join(ca.TXT("_acme-challenge.portal.example.com"), ","); got != "someone-elses-value" {
		t.Fatalf("the other value at the name: %q", got)
	}
	// A secret file other users can read stops the order before the CA is asked.
	_ = os.Chmod(secretFile, 0o644)
	before := ca.OrdersPlaced
	if _, err = Order(ctx, dir, stepJob("ORDER"), g, csrPEM, opt); stepCode(err) != "dns_credential" || ca.OrdersPlaced != before {
		t.Fatalf("got %v", err)
	}
}

func TestRFC2136ConfigIsStrict(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "runner.json")
	load := func(d DNSConfig) error {
		out, _ := json.Marshal(RunnerConfig{Connectors: map[string]*ConnectorConfig{"ca": {DirectoryURL: "https://acme.example/dir", TermsAgreed: true, DNS: d}}})
		_ = os.WriteFile(path, out, 0o600)
		_, err := LoadRunnerConfig(path)
		return err
	}
	good := DNSConfig{Provider: "rfc2136", Zone: "example.com", Server: "ns1.example.com:53", TSIGKeyName: "clm-runner.keys.example.com",
		TSIGAlgorithm: "hmac-sha512", TSIGSecretFile: "/etc/quarkshield-clm/tsig.secret"}
	if err := load(good); err != nil {
		t.Fatalf("the good configuration was refused: %v", err)
	}
	bad := map[string]func(*DNSConfig){
		"no port":             func(d *DNSConfig) { d.Server = "ns1.example.com" },
		"port 0":              func(d *DNSConfig) { d.Server = "ns1.example.com:0" },
		"an address with a /": func(d *DNSConfig) { d.Server = "https://ns1.example.com:53" },
		"no zone":             func(d *DNSConfig) { d.Zone = "" },
		"no key name":         func(d *DNSConfig) { d.TSIGKeyName = "" },
		"upper case key name": func(d *DNSConfig) { d.TSIGKeyName = "CLM.example.com" },
		"hmac-md5":            func(d *DNSConfig) { d.TSIGAlgorithm = "hmac-md5" },
		"hmac-sha1":           func(d *DNSConfig) { d.TSIGAlgorithm = "hmac-sha1" },
		"no secret file":      func(d *DNSConfig) { d.TSIGSecretFile = "" },
		"a Cloudflare field":  func(d *DNSConfig) { d.TokenFile = "/etc/t" },
		"an API address":      func(d *DNSConfig) { d.APIBase = "https://gw.example.com" },
	}
	for name, change := range bad {
		d := good
		change(&d)
		if err := load(d); err == nil {
			t.Errorf("accepted: %s", name)
		}
	}
	// The TSIG fields belong to no other provider.
	if err := load(DNSConfig{Provider: "cloudflare", ZoneID: strings.Repeat("0a", 16), TokenFile: "/etc/t", Server: "ns1.example.com:53"}); err == nil {
		t.Error("dns.server was accepted with cloudflare")
	}
	// The secret must be base64 of at least 16 bytes, in a file only the owner reads.
	file := filepath.Join(dir, "secret")
	for text, ok := range map[string]bool{base64.StdEncoding.EncodeToString([]byte("0123456789abcdef")): true, "c2hvcnQ=": false, "not base64!": false} {
		_ = os.WriteFile(file, []byte(text+"\n"), 0o600)
		if _, err := readTSIGSecret(file); (err == nil) != ok {
			t.Errorf("secret %q: %v", text, err)
		}
	}
}
