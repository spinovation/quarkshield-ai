package clm

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"quarkshield-scanner/clm/clmtest"
)

// httpGrant is a grant for two plain names: a wildcard cannot be proven over HTTP.
func httpGrant(t *testing.T, ca *clmtest.FakeCA) *Grant {
	return stepGrant(t, ca, func(m map[string]interface{}) {
		m["names"] = []interface{}{"portal.example.com", "www.example.com"}
	})
}

func hostOf(u string) string { return strings.TrimPrefix(u, "http://") }

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

func orderWith(t *testing.T, ca *clmtest.FakeCA, g *Grant, dir string) (*IssuedCert, error) {
	t.Helper()
	csrPEM, err := GenerateKeyAndCSR(t.TempDir(), stepJob("GENERATE_KEY_AND_CSR"), g)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return Order(ctx, dir, stepJob("ORDER"), g, csrPEM, OrderOptions{Resolver: ca.Resolver(), PollInterval: 5 * time.Millisecond})
}

func useHTTP(h HTTPChallengeConfig) func(*ConnectorConfig) {
	return func(c *ConnectorConfig) {
		c.Challenge, c.HTTP, c.DNS = "http-01", &h, DNSConfig{}
	}
}

func TestOrderOverHTTP01(t *testing.T) {
	check := func(t *testing.T, ca *clmtest.FakeCA, issued *IssuedCert, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(issued.Leaf.DNSNames, ","); got != "portal.example.com,www.example.com" {
			t.Fatalf("names: %s", got)
		}
		if ca.HTTPFetches != 2 || ca.TXTCreated != 0 || ca.Issued != 1 {
			t.Fatalf("fetches %d, TXT %d, issued %d", ca.HTTPFetches, ca.TXTCreated, ca.Issued)
		}
	}
	t.Run("webroot", func(t *testing.T) {
		ca := clmtest.NewFakeCA()
		defer ca.Close()
		root := t.TempDir()
		// The web server: a plain file server over the web root, as nginx or Apache is.
		var served []string
		web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			served = append(served, r.Host)
			if info, err := os.Stat(filepath.Join(root, filepath.FromSlash(r.URL.Path))); err == nil && info.Mode().Perm()&0o004 == 0 {
				http.Error(w, "the web server's user cannot read the file", 403)
				return
			}
			http.FileServer(http.Dir(root)).ServeHTTP(w, r)
		}))
		defer web.Close()
		ca.HTTP01Target = hostOf(web.URL)
		old := syscallUmask(0o077) // a runner started with a tight umask
		issued, err := orderWith(t, ca, httpGrant(t, ca), runnerDir(t, ca, useHTTP(HTTPChallengeConfig{Mode: "webroot", Webroot: root})))
		syscallUmask(old)
		check(t, ca, issued, err)
		if strings.Join(served, ",") != "portal.example.com,www.example.com" {
			t.Fatalf("the CA asked for: %v", served)
		}
		left, _ := os.ReadDir(filepath.Join(root, ".well-known", "acme-challenge"))
		if len(left) != 0 {
			t.Fatalf("%d answer files were left behind", len(left))
		}
	})
	t.Run("listen", func(t *testing.T) {
		ca := clmtest.NewFakeCA()
		defer ca.Close()
		addr := freeAddr(t)
		ca.HTTP01Target = addr
		issued, err := orderWith(t, ca, httpGrant(t, ca), runnerDir(t, ca, useHTTP(HTTPChallengeConfig{Mode: "listen", Listen: addr})))
		check(t, ca, issued, err)
		// The runner stops listening when the proof is over.
		if c, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
			c.Close()
			t.Fatal("the runner is still listening after the order")
		}
	})
	t.Run("stateless", func(t *testing.T) {
		ca := clmtest.NewFakeCA()
		defer ca.Close()
		dir := runnerDir(t, ca, useHTTP(HTTPChallengeConfig{Mode: "stateless"}))
		// The web server is set up once with the thumbprint, before any order.
		thumb, err := AccountThumbprint(dir, "pretend-ca")
		if err != nil {
			t.Fatal(err)
		}
		web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if token, ok := strings.CutPrefix(r.URL.Path, "/.well-known/acme-challenge/"); ok {
				_, _ = io.WriteString(w, token+"."+thumb)
				return
			}
			http.NotFound(w, r)
		}))
		defer web.Close()
		ca.HTTP01Target = hostOf(web.URL)
		issued, err := orderWith(t, ca, httpGrant(t, ca), dir)
		check(t, ca, issued, err)
		if again, _ := AccountThumbprint(dir, "pretend-ca"); again != thumb {
			t.Fatal("the thumbprint changed between two calls")
		}
	})
}

func TestHTTP01Refusals(t *testing.T) {
	t.Run("a wildcard is refused before anything is ordered", func(t *testing.T) {
		ca := clmtest.NewFakeCA()
		defer ca.Close()
		_, err := orderWith(t, ca, stepGrant(t, ca, nil), runnerDir(t, ca, useHTTP(HTTPChallengeConfig{Mode: "stateless"})))
		if stepCode(err) != "wildcard_needs_dns" || ca.OrdersPlaced != 0 || ca.Accounts != 0 {
			t.Fatalf("%v (orders %d, accounts %d)", err, ca.OrdersPlaced, ca.Accounts)
		}
	})
	t.Run("a web root that is not there", func(t *testing.T) {
		ca := clmtest.NewFakeCA()
		defer ca.Close()
		_, err := orderWith(t, ca, httpGrant(t, ca), runnerDir(t, ca, useHTTP(HTTPChallengeConfig{Mode: "webroot", Webroot: filepath.Join(t.TempDir(), "missing")})))
		if stepCode(err) != "http_webroot" || ca.HTTPFetches != 0 {
			t.Fatalf("%v", err)
		}
	})
	t.Run("a port that is taken", func(t *testing.T) {
		ca := clmtest.NewFakeCA()
		defer ca.Close()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		_, err = orderWith(t, ca, httpGrant(t, ca), runnerDir(t, ca, useHTTP(HTTPChallengeConfig{Mode: "listen", Listen: ln.Addr().String()})))
		if stepCode(err) != "http_listen" || ca.HTTPFetches != 0 {
			t.Fatalf("%v", err)
		}
	})
	t.Run("the web server answers something else", func(t *testing.T) {
		ca := clmtest.NewFakeCA()
		defer ca.Close()
		web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "<html>welcome</html>") }))
		defer web.Close()
		ca.HTTP01Target = hostOf(web.URL)
		_, err := orderWith(t, ca, httpGrant(t, ca), runnerDir(t, ca, useHTTP(HTTPChallengeConfig{Mode: "stateless"})))
		if stepCode(err) != "ca_unauthorized" || ca.Issued != 0 || !strings.Contains(err.Error(), "expected value") {
			t.Fatalf("%v", err)
		}
	})
	t.Run("nothing answers on the name", func(t *testing.T) {
		ca := clmtest.NewFakeCA()
		defer ca.Close()
		ca.HTTP01Target = freeAddr(t)
		_, err := orderWith(t, ca, httpGrant(t, ca), runnerDir(t, ca, useHTTP(HTTPChallengeConfig{Mode: "stateless"})))
		if stepCode(err) != "ca_unauthorized" || ca.Issued != 0 {
			t.Fatalf("%v", err)
		}
	})
}

// The runner's own listener answers the one challenge address and nothing else.
func TestListenSolverAnswersOnlyTheChallenge(t *testing.T) {
	addr := freeAddr(t)
	l := &ListenSolver{Addr: addr}
	token := "tokentokentokentoken-_0123"
	if err := l.Present(context.Background(), "www.example.com", token, token+".thumb"); err != nil {
		t.Fatal(err)
	}
	get := func(method, path string) (int, string) {
		req, _ := http.NewRequest(method, "http://"+addr+path, nil)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		body, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(body)
	}
	if code, body := get("GET", "/.well-known/acme-challenge/"+token); code != 200 || body != token+".thumb" {
		t.Fatalf("%d %q", code, body)
	}
	for _, c := range [][2]string{{"GET", "/"}, {"GET", "/.well-known/acme-challenge/"}, {"GET", "/.well-known/acme-challenge/other-token-0123456789"},
		{"GET", "/.well-known/acme-challenge/" + token + "/x"}, {"POST", "/.well-known/acme-challenge/" + token}, {"GET", "/../etc/passwd"}} {
		if code, _ := get(c[0], c[1]); code != 404 {
			t.Errorf("%s %s answered %d", c[0], c[1], code)
		}
	}
	if err := l.CleanUp(context.Background(), "www.example.com", token); err != nil {
		t.Fatal(err)
	}
	if c, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
		c.Close()
		t.Fatal("still listening after clean up")
	}
}

func TestExternalAccountBinding(t *testing.T) {
	key := bytes.Repeat([]byte{0x5a, 0x01, 0xfe}, 11) // 33 bytes: the base64 forms differ
	setup := func(t *testing.T, change func(*clmtest.FakeCA, *EABConfig, string)) (*clmtest.FakeCA, string) {
		ca := clmtest.NewFakeCA()
		t.Cleanup(ca.Close)
		ca.EABRequired = true
		ca.EABKeys["kid-customer-0042"] = key
		dir := runnerDir(t, ca, nil)
		file := filepath.Join(dir, "eab.key")
		if err := os.WriteFile(file, []byte(base64.RawURLEncoding.EncodeToString(key)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		eab := &EABConfig{KeyID: "kid-customer-0042", HMACKeyFile: file}
		if change != nil {
			change(ca, eab, file)
		}
		var cfg RunnerConfig
		raw, _ := os.ReadFile(filepath.Join(dir, "runner.json"))
		_ = json.Unmarshal(raw, &cfg)
		cfg.Connectors["pretend-ca"].EAB = eab
		out, _ := json.Marshal(cfg)
		_ = os.WriteFile(filepath.Join(dir, "runner.json"), out, 0o600)
		return ca, dir
	}
	t.Run("binds once and finds the account afterwards", func(t *testing.T) {
		ca, dir := setup(t, nil)
		g := stepGrant(t, ca, nil)
		for i := 1; i <= 2; i++ {
			if _, err := orderWith(t, ca, g, dir); err != nil {
				t.Fatalf("order %d: %v", i, err)
			}
		}
		// The key is good once. The second order must not send it again.
		if ca.AccountsCreated != 1 || ca.EABUsed["kid-customer-0042"] != 1 || ca.Issued != 2 {
			t.Fatalf("accounts created %d, key used %d, issued %d", ca.AccountsCreated, ca.EABUsed["kid-customer-0042"], ca.Issued)
		}
	})
	for name, change := range map[string]func(*clmtest.FakeCA, *EABConfig, string){
		"HS512": func(_ *clmtest.FakeCA, e *EABConfig, _ string) { e.Algorithm = "HS512" },
		"key in padded base64": func(_ *clmtest.FakeCA, _ *EABConfig, f string) {
			_ = os.WriteFile(f, []byte(base64.URLEncoding.EncodeToString(key)), 0o600)
		},
		"key in plain base64": func(_ *clmtest.FakeCA, _ *EABConfig, f string) {
			_ = os.WriteFile(f, []byte(base64.StdEncoding.EncodeToString(key)), 0o600)
		},
		"CA does not demand it": func(ca *clmtest.FakeCA, _ *EABConfig, _ string) { ca.EABRequired = false },
	} {
		t.Run(name, func(t *testing.T) {
			ca, dir := setup(t, change)
			if _, err := orderWith(t, ca, stepGrant(t, ca, nil), dir); err != nil {
				t.Fatal(err)
			}
			if ca.EABUsed["kid-customer-0042"] != 1 {
				t.Fatal("the binding was not sent")
			}
		})
	}
	refused := map[string]struct {
		change func(*clmtest.FakeCA, *EABConfig, string)
		code   string
	}{
		"a different key": {func(ca *clmtest.FakeCA, _ *EABConfig, _ string) {
			ca.EABKeys["kid-customer-0042"] = []byte("another key, 16+ bytes")
		}, "ca_unauthorized"},
		"an unknown key ID":      {func(_ *clmtest.FakeCA, e *EABConfig, _ string) { e.KeyID = "kid-nobody" }, "ca_unauthorized"},
		"a key already used":     {func(ca *clmtest.FakeCA, _ *EABConfig, _ string) { ca.EABUsed["kid-customer-0042"] = 1 }, "ca_unauthorized"},
		"a key file others read": {func(_ *clmtest.FakeCA, _ *EABConfig, f string) { _ = os.Chmod(f, 0o644) }, "eab_credential"},
		"a key that is not base64": {func(_ *clmtest.FakeCA, _ *EABConfig, f string) {
			_ = os.WriteFile(f, []byte("not*base64*at*all*here"), 0o600)
		}, "eab_credential"},
		"a key that is too short": {func(_ *clmtest.FakeCA, _ *EABConfig, f string) { _ = os.WriteFile(f, []byte("c2hvcnQ"), 0o600) }, "eab_credential"},
	}
	for name, c := range refused {
		t.Run(name, func(t *testing.T) {
			ca, dir := setup(t, c.change)
			_, err := orderWith(t, ca, stepGrant(t, ca, nil), dir)
			var se *StepError
			if stepCode(err) != c.code || ca.AccountsCreated != 0 || ca.OrdersPlaced != 0 {
				t.Fatalf("%v (accounts %d, orders %d)", err, ca.AccountsCreated, ca.OrdersPlaced)
			}
			if errors.As(err, &se) && se.Retry {
				t.Fatal("trying again cannot help, but the step asks for a retry")
			}
		})
	}
	t.Run("the CA demands a binding and the connector has none", func(t *testing.T) {
		ca := clmtest.NewFakeCA()
		defer ca.Close()
		ca.EABRequired = true
		_, err := orderWith(t, ca, stepGrant(t, ca, nil), runnerDir(t, ca, nil))
		if stepCode(err) != "ca_external_account_required" || ca.AccountsCreated != 0 || !strings.Contains(err.Error(), "eab") {
			t.Fatalf("%v", err)
		}
	})
}

func TestChallengeAndEABConfigIsStrict(t *testing.T) {
	path := filepath.Join(t.TempDir(), "runner.json")
	load := func(c ConnectorConfig) error {
		out, _ := json.Marshal(RunnerConfig{Connectors: map[string]*ConnectorConfig{"ca": &c}})
		_ = os.WriteFile(path, out, 0o600)
		_, err := LoadRunnerConfig(path)
		return err
	}
	dns := DNSConfig{Provider: "cloudflare", ZoneID: strings.Repeat("0a", 16), TokenFile: "/etc/t"}
	base := ConnectorConfig{DirectoryURL: "https://acme.example/dir", TermsAgreed: true}
	with := func(change func(*ConnectorConfig)) ConnectorConfig {
		c := base
		change(&c)
		return c
	}
	httpWith := func(h HTTPChallengeConfig, change func(*ConnectorConfig)) ConnectorConfig {
		return with(func(c *ConnectorConfig) {
			c.Challenge, c.HTTP = "http-01", &h
			if change != nil {
				change(c)
			}
		})
	}
	eab := &EABConfig{KeyID: "kid-1", HMACKeyFile: "/etc/quarkshield-clm/eab.key"}
	good := map[string]ConnectorConfig{
		"dns-01 by default": with(func(c *ConnectorConfig) { c.DNS = dns }),
		"dns-01 named":      with(func(c *ConnectorConfig) { c.DNS, c.Challenge = dns, "dns-01" }),
		"webroot":           httpWith(HTTPChallengeConfig{Mode: "webroot", Webroot: "/var/www/html"}, nil),
		"listen, default":   httpWith(HTTPChallengeConfig{Mode: "listen"}, nil),
		"listen on a port":  httpWith(HTTPChallengeConfig{Mode: "listen", Listen: ":8089"}, nil),
		"listen on an IPv6": httpWith(HTTPChallengeConfig{Mode: "listen", Listen: "[::1]:8089"}, nil),
		"stateless":         httpWith(HTTPChallengeConfig{Mode: "stateless"}, nil),
		"eab with dns-01":   with(func(c *ConnectorConfig) { c.DNS, c.EAB = dns, eab }),
		"eab with http-01":  httpWith(HTTPChallengeConfig{Mode: "stateless"}, func(c *ConnectorConfig) { c.EAB = eab }),
		"eab with an HS384": with(func(c *ConnectorConfig) {
			c.DNS, c.EAB = dns, &EABConfig{KeyID: "k", HMACKeyFile: "/e", Algorithm: "HS384"}
		}),
	}
	for name, c := range good {
		if err := load(c); err != nil {
			t.Errorf("refused: %s: %v", name, err)
		}
	}
	bad := map[string]ConnectorConfig{
		"an unknown challenge":       with(func(c *ConnectorConfig) { c.DNS, c.Challenge = dns, "tls-alpn-01" }),
		"http-01 with no http part":  with(func(c *ConnectorConfig) { c.Challenge = "http-01" }),
		"http-01 with a dns part":    httpWith(HTTPChallengeConfig{Mode: "stateless"}, func(c *ConnectorConfig) { c.DNS = dns }),
		"http-01 with dns_check":     httpWith(HTTPChallengeConfig{Mode: "stateless"}, func(c *ConnectorConfig) { c.DNSCheck = "wait" }),
		"an http part with dns-01":   with(func(c *ConnectorConfig) { c.DNS, c.HTTP = dns, &HTTPChallengeConfig{Mode: "stateless"} }),
		"no mode":                    httpWith(HTTPChallengeConfig{}, nil),
		"an unknown mode":            httpWith(HTTPChallengeConfig{Mode: "tls"}, nil),
		"webroot with no directory":  httpWith(HTTPChallengeConfig{Mode: "webroot"}, nil),
		"a relative webroot":         httpWith(HTTPChallengeConfig{Mode: "webroot", Webroot: "www/html"}, nil),
		"webroot with listen":        httpWith(HTTPChallengeConfig{Mode: "webroot", Webroot: "/var/www", Listen: ":80"}, nil),
		"listen with no port":        httpWith(HTTPChallengeConfig{Mode: "listen", Listen: "0.0.0.0"}, nil),
		"listen with an address":     httpWith(HTTPChallengeConfig{Mode: "listen", Listen: "http://0.0.0.0:80"}, nil),
		"listen with a webroot":      httpWith(HTTPChallengeConfig{Mode: "listen", Webroot: "/var/www"}, nil),
		"stateless with a webroot":   httpWith(HTTPChallengeConfig{Mode: "stateless", Webroot: "/var/www"}, nil),
		"eab with no key ID":         with(func(c *ConnectorConfig) { c.DNS, c.EAB = dns, &EABConfig{HMACKeyFile: "/e"} }),
		"eab with a space in the ID": with(func(c *ConnectorConfig) { c.DNS, c.EAB = dns, &EABConfig{KeyID: "kid 1", HMACKeyFile: "/e"} }),
		"eab with no key file":       with(func(c *ConnectorConfig) { c.DNS, c.EAB = dns, &EABConfig{KeyID: "k"} }),
		"eab with HS1": with(func(c *ConnectorConfig) {
			c.DNS, c.EAB = dns, &EABConfig{KeyID: "k", HMACKeyFile: "/e", Algorithm: "HS1"}
		}),
		"eab on a private CA":     {Type: "adcs", DirectoryURL: "https://ca.example/certsrv", ADCS: &ADCSConfig{Template: "WebServer", CredentialsFile: "/e"}, EAB: eab},
		"http-01 on a private CA": {Type: "adcs", DirectoryURL: "https://ca.example/certsrv", ADCS: &ADCSConfig{Template: "WebServer", CredentialsFile: "/e"}, Challenge: "http-01"},
	}
	for name, c := range bad {
		if err := load(c); err == nil {
			t.Errorf("accepted: %s", name)
		}
	}
	// A misspelled field is refused, not ignored.
	_ = os.WriteFile(path, []byte(`{"connectors":{"ca":{"directory_url":"https://acme.example/dir","terms_agreed":true,"challenge":"http-01","http":{"mode":"webroot","web_root":"/var/www"}}}}`), 0o600)
	if _, err := LoadRunnerConfig(path); err == nil {
		t.Error("http.web_root was accepted")
	}
	// The private CA entry above is good without the extra parts, so the test proves what it means to.
	if err := load(ConnectorConfig{Type: "adcs", DirectoryURL: "https://ca.example/certsrv", ADCS: &ADCSConfig{Template: "WebServer", CredentialsFile: "/e"}}); err != nil {
		t.Errorf("the private CA entry is refused on its own: %v", err)
	}
}
