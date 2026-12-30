package clm

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

// pretendNginx is a real TLS listener that takes its key exchange groups from the
// helper's file, the way Nginx takes them from ssl_ecdh_curve. It reads the file at
// each handshake, so a "reload" is not needed for it to follow the file. Without a
// directive it offers classical groups only, like a web server on an old OpenSSL.
type pretendNginx struct {
	t      *testing.T
	ln     net.Listener
	file   string
	cert   tls.Certificate
	mu     sync.Mutex
	pinned []tls.CurveID // when set, the file is ignored: the include is in the wrong place
}

var groupByName = map[string]tls.CurveID{
	"X25519MLKEM768": groupX25519MLKEM768, "SecP384r1MLKEM1024": groupSecP384r1MLKEM1024,
	"X25519": tls.X25519, "prime256v1": tls.CurveP256, "secp384r1": tls.CurveP384,
}

var directiveRe = regexp.MustCompile(`(?m)^ssl_ecdh_curve ([A-Za-z0-9:]+);$`)

func (s *pretendNginx) groups() []tls.CurveID {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pinned != nil {
		return s.pinned
	}
	data, _ := os.ReadFile(s.file)
	m := directiveRe.FindStringSubmatch(string(data))
	if m == nil {
		return []tls.CurveID{tls.X25519, tls.CurveP256}
	}
	var out []tls.CurveID
	for _, name := range strings.Split(m[1], ":") {
		id, ok := groupByName[name]
		if !ok {
			s.t.Errorf("the file names a group the pretend server does not know: %s", name)
		}
		out = append(out, id)
	}
	return out
}

func (s *pretendNginx) pin(groups []tls.CurveID) {
	s.mu.Lock()
	s.pinned = groups
	s.mu.Unlock()
}

func newPretendNginx(t *testing.T, file string) *pretendNginx {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "shop.example.com"},
		DNSNames: []string{"shop.example.com"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	s := &pretendNginx{t: t, file: file, cert: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}}
	s.ln, err = tls.Listen("tcp", "127.0.0.1:0", &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
		return &tls.Config{Certificates: []tls.Certificate{s.cert}, CurvePreferences: s.groups(), MinVersion: tls.VersionTLS12}, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := s.ln.Accept()
			if err != nil {
				return
			}
			go func() {
				_ = c.(*tls.Conn).Handshake()
				_ = c.Close()
			}()
		}
	}()
	t.Cleanup(func() { _ = s.ln.Close() })
	return s
}

// kexHost is a helper directory with a key exchange binding, a pretend web server and
// the customer's own commands for it.
type kexHost struct {
	t      *testing.T
	dir    string
	file   string
	srv    *pretendNginx
	g      *Grant
	opt    KexOptions
	reload string // a file the reload command adds a line to
}

type kexHostOptions struct {
	profile, classical string
	version            string // what the version command prints
	include            bool   // whether the main configuration includes the helper's file
	elsewhere          string // an extra line in the main configuration
	noDump             bool
	testFailsWith      string // the configuration test fails while the file holds this text
	reloadFailsWith    string // the reload fails while the file holds this text
	reloadAlwaysFails  bool
}

func sh(t *testing.T, path, body string) []string {
	t.Helper()
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return []string{path}
}

func newKexHost(t *testing.T, o kexHostOptions) *kexHost {
	t.Helper()
	if o.profile == "" {
		o.profile = "kex-hybrid-default"
	}
	if o.classical == "" {
		o.classical = "allowed"
	}
	if o.version == "" {
		o.version = "nginx version: nginx/1.31.11\nbuilt with OpenSSL 3.6.4 1 Oct 2026\nTLS SNI support enabled"
	}
	dir := t.TempDir()
	h := &kexHost{t: t, dir: dir, reload: filepath.Join(dir, "reloads")}
	file, include, err := KexSetup(dir, "bnd_kex_shop")
	if err != nil {
		t.Fatal(err)
	}
	if include != "include "+file+";" {
		t.Fatalf("include line: %q", include)
	}
	h.file = file
	h.srv = newPretendNginx(t, file)
	h.g = &Grant{Kind: KindKeyExchange, Version: 1, GrantID: "grt_kex", Tenant: "examplecorp", BindingID: "bnd_kex_shop",
		Names: []string{"shop.example.com"}, Kex: GrantKex{Profile: o.profile, ClassicalClients: o.classical},
		Target:                 GrantTarget{Action: "nginx.reload", VerifyAddress: h.srv.ln.Addr().String(), VerifySNI: "shop.example.com"},
		MaxChangesPerSevenDays: 5, ExpiresAt: time.Now().Add(24 * time.Hour)}
	h.opt = KexOptions{Wait: 1500 * time.Millisecond, Interval: 20 * time.Millisecond}

	main := filepath.Join(dir, "main.conf")
	conf := "server {\n    listen 443 ssl;\n"
	if o.elsewhere != "" {
		conf += "    " + o.elsewhere + "\n"
	}
	if o.include {
		conf += "    " + include + "\n"
	}
	conf += "}\n"
	if err := os.WriteFile(main, []byte(conf), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "version.txt"), []byte(o.version+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	failWhen := func(text string) string {
		if text == "" {
			return ""
		}
		return "if grep -q '" + text + "' '" + file + "'; then echo 'unknown group in " + file + "' >&2; exit 1; fi\n"
	}
	dump := "echo '# configuration file " + main + ":'\ncat '" + main + "'\n"
	if o.include {
		dump += "echo '# configuration file " + file + ":'\ncat '" + file + "'\n"
	}
	reload := failWhen(o.reloadFailsWith) + "echo reloaded >> '" + h.reload + "'"
	if o.reloadAlwaysFails {
		reload = "echo 'nginx is not running' >&2; exit 1"
	}
	cmds := &ActionCommands{
		Test:    sh(t, filepath.Join(dir, "test.sh"), failWhen(o.testFailsWith)+"exit 0"),
		Reload:  sh(t, filepath.Join(dir, "reload.sh"), reload),
		Version: sh(t, filepath.Join(dir, "version.sh"), "cat '"+filepath.Join(dir, "version.txt")+"' >&2"),
		Dump:    sh(t, filepath.Join(dir, "dump.sh"), dump),
	}
	if o.noDump {
		cmds.Dump = nil
	}
	cfg, _ := json.Marshal(HelperConfig{Actions: map[string]*ActionCommands{"nginx.reload": cmds}})
	if err := os.WriteFile(filepath.Join(dir, "helper.json"), cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	return h
}

func (h *kexHost) job(id, step string) *Job {
	return &Job{JobID: id, BindingID: h.g.BindingID, GrantID: h.g.GrantID, GrantVersion: 1, Kind: KindKeyExchange,
		Step: step, Trigger: "manual", LeaseExpiresAt: time.Now().Add(10 * time.Minute)}
}

func (h *kexHost) content() string {
	data, err := os.ReadFile(h.file)
	if err != nil {
		h.t.Fatal(err)
	}
	return string(data)
}

func (h *kexHost) reloads() int {
	data, _ := os.ReadFile(h.reload)
	return strings.Count(string(data), "reloaded")
}

func (h *kexHost) hasRecord() bool {
	_, err := os.Stat(kexChangePath(h.dir, h.g.BindingID))
	return err == nil
}

func wantKexOutcome(t *testing.T, what string, o Outcome, result, code string) {
	t.Helper()
	if o.Result != result || o.Code != code {
		t.Fatalf("%s: got %s/%s (%s), want %s/%s", what, o.Result, o.Code, o.Message, result, code)
	}
}

func probeGroups(h *kexHost, groups ...tls.CurveID) KexProbe {
	return ProbeKex(context.Background(), h.g.Target.VerifyAddress, h.g.Target.VerifySNI, groups)
}

func TestKexApplyVerifyCleanup(t *testing.T) {
	cases := []struct {
		profile, classical, directive string
		hybrid                        tls.CurveID
	}{
		{"kex-hybrid-default", "allowed", "ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;", groupX25519MLKEM768},
		{"kex-hybrid-default", "refused", "ssl_ecdh_curve X25519MLKEM768;", groupX25519MLKEM768},
		{"kex-cnsa2", "allowed", "ssl_ecdh_curve SecP384r1MLKEM1024:secp384r1;", groupSecP384r1MLKEM1024},
		{"kex-cnsa2", "refused", "ssl_ecdh_curve SecP384r1MLKEM1024;", groupSecP384r1MLKEM1024},
	}
	for _, c := range cases {
		t.Run(c.profile+"/"+c.classical, func(t *testing.T) {
			h := newKexHost(t, kexHostOptions{profile: c.profile, classical: c.classical, include: true})
			ctx := context.Background()
			before := h.content()

			// Before the change the listener is classical only.
			if p := probeGroups(h, c.hybrid); p.Connected || !p.Refused {
				t.Fatalf("before the change a hybrid-only client should be declined: %+v", p)
			}
			o := ApplyKex(ctx, h.dir, h.job("job_1", "DEPLOY"), h.g, h.opt)
			wantKexOutcome(t, "apply", o, "done", "")
			if o.Group != KexGroupName(c.hybrid) {
				t.Fatalf("group reported: %q", o.Group)
			}
			if !strings.Contains(h.content(), "\n"+c.directive+"\n") || !strings.HasPrefix(h.content(), before) {
				t.Fatalf("file after the change:\n%s", h.content())
			}
			if h.reloads() != 1 || !h.hasRecord() {
				t.Fatalf("reloads %d, record %v", h.reloads(), h.hasRecord())
			}
			wantKexOutcome(t, "verify", VerifyKex(ctx, h.dir, h.job("job_1", "VERIFY"), h.g, h.opt), "done", "")
			if p := probeGroups(h, c.hybrid); !p.Connected || p.Group != c.hybrid {
				t.Fatalf("after the change: %+v", p)
			}
			cl := probeGroups(h, classicalGroups...)
			if (c.classical == "allowed") != cl.Connected || (c.classical == "refused") != cl.Refused {
				t.Fatalf("classical client after the change: %+v", cl)
			}
			wantKexOutcome(t, "cleanup", CleanupKex(h.dir, h.job("job_1", "CLEANUP"), h.g), "done", "")
			if h.hasRecord() {
				t.Fatal("the record of the previous setting was kept after cleanup")
			}

			// A second job under the same grant finds nothing to change and reloads anyway.
			o = ApplyKex(ctx, h.dir, h.job("job_2", "DEPLOY"), h.g, h.opt)
			wantKexOutcome(t, "second apply", o, "done", "")
			if h.hasRecord() {
				t.Fatal("a job that changed nothing left a record")
			}
			wantKexOutcome(t, "second verify", VerifyKex(ctx, h.dir, h.job("job_2", "VERIFY"), h.g, h.opt), "done", "")
		})
	}
}

func TestKexRefusesBeforeAnyChange(t *testing.T) {
	cases := []struct {
		name string
		o    kexHostOptions
		code string
		say  string
	}{
		{"file not included", kexHostOptions{}, "kex_file_not_included", "include "},
		{"groups set elsewhere", kexHostOptions{include: true, elsewhere: "ssl_ecdh_curve X25519:prime256v1;"}, "kex_set_elsewhere", "main.conf line 3"},
		{"groups set with ssl_conf_command", kexHostOptions{include: true, elsewhere: "ssl_conf_command Groups X25519;"}, "kex_set_elsewhere", "main.conf line 3"},
		{"old OpenSSL", kexHostOptions{include: true, version: "nginx version: nginx/1.24.0\nbuilt with OpenSSL 3.0.13 30 Jan 2024"}, "openssl_too_old", "OpenSSL 3.0.13"},
		{"no dump command", kexHostOptions{include: true, noDump: true}, "kex_cannot_inspect", "dump"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newKexHost(t, c.o)
			before := h.content()
			o := ApplyKex(context.Background(), h.dir, h.job("job_1", "DEPLOY"), h.g, h.opt)
			wantKexOutcome(t, "apply", o, "rolled_back", c.code)
			if !strings.Contains(o.Message, c.say) || !strings.Contains(o.Message, "othing was changed") {
				t.Fatalf("message: %s", o.Message)
			}
			if h.content() != before || h.reloads() != 0 || h.hasRecord() {
				t.Fatalf("something was changed: reloads %d, record %v, file:\n%s", h.reloads(), h.hasRecord(), h.content())
			}
		})
	}

	// A binding nobody ran kex-setup for.
	h := newKexHost(t, kexHostOptions{include: true})
	_ = os.Remove(h.file)
	wantKexOutcome(t, "no file", ApplyKex(context.Background(), h.dir, h.job("job_1", "DEPLOY"), h.g, h.opt), "rolled_back", "kex_file_missing")

	// A certificate job or grant never reaches the file.
	h = newKexHost(t, kexHostOptions{include: true})
	j := h.job("job_1", "DEPLOY")
	j.Kind = KindCertificate
	wantKexOutcome(t, "certificate job", ApplyKex(context.Background(), h.dir, j, h.g, h.opt), "rolled_back", "not_a_key_exchange_job")
	h.g.Target.Action = "apache.reload"
	wantKexOutcome(t, "apache", ApplyKex(context.Background(), h.dir, h.job("job_1", "DEPLOY"), h.g, h.opt), "rolled_back", "kex_server_not_supported")
}

func TestKexRollsBackWhenTheWebServerSaysNo(t *testing.T) {
	ctx := context.Background()

	// The configuration test fails with the new groups (an OpenSSL that does not know them).
	h := newKexHost(t, kexHostOptions{include: true, testFailsWith: "MLKEM"})
	before := h.content()
	o := ApplyKex(ctx, h.dir, h.job("job_1", "DEPLOY"), h.g, h.opt)
	wantKexOutcome(t, "test fails", o, "rolled_back", "config_test_failed")
	if h.content() != before || h.reloads() != 0 || h.hasRecord() {
		t.Fatalf("not rolled back: reloads %d, record %v, file:\n%s", h.reloads(), h.hasRecord(), h.content())
	}

	// The reload fails with the new groups and works again with the old content.
	h = newKexHost(t, kexHostOptions{include: true, reloadFailsWith: "MLKEM"})
	before = h.content()
	o = ApplyKex(ctx, h.dir, h.job("job_1", "DEPLOY"), h.g, h.opt)
	wantKexOutcome(t, "reload fails", o, "rolled_back", "reload_failed")
	if h.content() != before || h.reloads() != 1 || h.hasRecord() {
		t.Fatalf("not rolled back: reloads %d, record %v, file:\n%s", h.reloads(), h.hasRecord(), h.content())
	}

	// The reload fails whatever the file holds: a person has to look.
	h = newKexHost(t, kexHostOptions{include: true, reloadAlwaysFails: true})
	before = h.content()
	o = ApplyKex(ctx, h.dir, h.job("job_1", "DEPLOY"), h.g, h.opt)
	wantKexOutcome(t, "reload always fails", o, "needs_attention", "reload_failed")
	if h.content() != before {
		t.Fatalf("the previous content was not written back:\n%s", h.content())
	}
}

func TestKexVerifyPutsThePreviousSettingBack(t *testing.T) {
	ctx := context.Background()

	// The file is included where it has no effect: the listener stays classical.
	h := newKexHost(t, kexHostOptions{include: true})
	before := h.content()
	h.srv.pin([]tls.CurveID{tls.X25519, tls.CurveP256})
	wantKexOutcome(t, "apply", ApplyKex(ctx, h.dir, h.job("job_1", "DEPLOY"), h.g, h.opt), "done", "")
	o := VerifyKex(ctx, h.dir, h.job("job_1", "VERIFY"), h.g, h.opt)
	wantKexOutcome(t, "verify", o, "rolled_back", "kex_not_as_granted")
	if !strings.Contains(o.Message, "declined a handshake that offered only X25519MLKEM768") || !strings.Contains(o.Message, "default server of an address and port") {
		t.Fatalf("message: %s", o.Message)
	}
	if h.content() != before || h.reloads() != 2 || h.hasRecord() {
		t.Fatalf("not rolled back: reloads %d, record %v, file:\n%s", h.reloads(), h.hasRecord(), h.content())
	}

	// The grant refuses classical clients, but the listener still takes them. P-256 here,
	// because this pretend server runs in the test process and would decline X25519
	// itself in FIPS mode; kex_child_test.go covers X25519 with a listener outside it.
	h = newKexHost(t, kexHostOptions{include: true, classical: "refused"})
	before = h.content()
	h.srv.pin([]tls.CurveID{groupX25519MLKEM768, tls.CurveP256})
	wantKexOutcome(t, "apply", ApplyKex(ctx, h.dir, h.job("job_1", "DEPLOY"), h.g, h.opt), "done", "")
	o = VerifyKex(ctx, h.dir, h.job("job_1", "VERIFY"), h.g, h.opt)
	wantKexOutcome(t, "verify", o, "rolled_back", "kex_not_as_granted")
	if !strings.Contains(o.Message, "still connects (with P-256)") || h.content() != before {
		t.Fatalf("message: %s\nfile:\n%s", o.Message, h.content())
	}

	// The grant allows classical clients, but the listener now declines them.
	h = newKexHost(t, kexHostOptions{include: true})
	h.srv.pin([]tls.CurveID{groupX25519MLKEM768})
	wantKexOutcome(t, "apply", ApplyKex(ctx, h.dir, h.job("job_1", "DEPLOY"), h.g, h.opt), "done", "")
	o = VerifyKex(ctx, h.dir, h.job("job_1", "VERIFY"), h.g, h.opt)
	wantKexOutcome(t, "verify", o, "rolled_back", "kex_not_as_granted")
	if !strings.Contains(o.Message, "can no longer connect") {
		t.Fatalf("message: %s", o.Message)
	}

	// Nothing answers at the address.
	h = newKexHost(t, kexHostOptions{include: true})
	wantKexOutcome(t, "apply", ApplyKex(ctx, h.dir, h.job("job_1", "DEPLOY"), h.g, h.opt), "done", "")
	_ = h.srv.ln.Close()
	o = VerifyKex(ctx, h.dir, h.job("job_1", "VERIFY"), h.g, h.opt)
	wantKexOutcome(t, "verify", o, "rolled_back", "kex_not_as_granted")
	if !strings.Contains(o.Message, "did not answer") {
		t.Fatalf("message: %s", o.Message)
	}

	// A job that changed nothing has no setting of its own to go back to.
	h = newKexHost(t, kexHostOptions{include: true})
	wantKexOutcome(t, "apply", ApplyKex(ctx, h.dir, h.job("job_1", "DEPLOY"), h.g, h.opt), "done", "")
	wantKexOutcome(t, "cleanup", CleanupKex(h.dir, h.job("job_1", "CLEANUP"), h.g), "done", "")
	applied := h.content()
	wantKexOutcome(t, "apply again", ApplyKex(ctx, h.dir, h.job("job_2", "DEPLOY"), h.g, h.opt), "done", "")
	h.srv.pin([]tls.CurveID{tls.X25519})
	o = VerifyKex(ctx, h.dir, h.job("job_2", "VERIFY"), h.g, h.opt)
	wantKexOutcome(t, "verify with nothing to restore", o, "needs_attention", "kex_not_as_granted")
	if h.content() != applied {
		t.Fatal("the file was changed by a job that had nothing to put back")
	}
}

func TestKexRetryKeepsTheOriginalSetting(t *testing.T) {
	ctx := context.Background()
	h := newKexHost(t, kexHostOptions{include: true})
	// The customer had an older, classical setting in the file (from an earlier grant).
	old := kexHeader(h.g.BindingID) + "ssl_ecdh_curve X25519:prime256v1;\n"
	if err := os.WriteFile(h.file, []byte(old), 0o644); err != nil {
		t.Fatal(err)
	}
	wantKexOutcome(t, "apply", ApplyKex(ctx, h.dir, h.job("job_1", "DEPLOY"), h.g, h.opt), "done", "")
	// The result was lost on the way to the server, so the same job is tried again.
	wantKexOutcome(t, "apply again", ApplyKex(ctx, h.dir, h.job("job_1", "DEPLOY"), h.g, h.opt), "done", "")
	h.srv.pin([]tls.CurveID{tls.X25519})
	o := VerifyKex(ctx, h.dir, h.job("job_1", "VERIFY"), h.g, h.opt)
	wantKexOutcome(t, "verify", o, "rolled_back", "kex_not_as_granted")
	if h.content() != old {
		t.Fatalf("went back to something other than the original setting:\n%s", h.content())
	}
}

func TestKexSetupLeavesAnExistingFileAlone(t *testing.T) {
	dir := t.TempDir()
	file, _, err := KexSetup(dir, "bnd_kex_shop")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("ssl_ecdh_curve X25519MLKEM768;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := KexSetup(dir, "bnd_kex_shop"); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(file); string(data) != "ssl_ecdh_curve X25519MLKEM768;\n" {
		t.Fatalf("the file was replaced: %q", data)
	}
	if _, _, err := KexSetup(dir, "../etc"); err == nil {
		t.Fatal("a binding ID with a path in it was accepted")
	}
}

func TestInspectNginxDump(t *testing.T) {
	ours := "/etc/quarkshield-clm/kex/bnd_kex_shop/nginx.conf"
	dump := strings.Join([]string{
		"nginx: the configuration file /etc/nginx/nginx.conf syntax is ok",
		"nginx: configuration file /etc/nginx/nginx.conf test is successful",
		"# configuration file /etc/nginx/nginx.conf:",
		"http {",
		"    # ssl_ecdh_curve X25519;   (an old line, commented out)",
		"    ssl_protocols TLSv1.2 TLSv1.3;",
		"    include /etc/nginx/conf.d/*.conf;",
		"}",
		"# configuration file /etc/nginx/conf.d/shop.conf:",
		"server {",
		"    listen 443 ssl; ssl_ecdh_curve prime256v1;",
		"    include " + ours + ";",
		"}",
		"# configuration file " + ours + ":",
		"# Written by quarkshield-clm for binding bnd_kex_shop.",
		"ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;",
		"# configuration file /etc/nginx/conf.d/api.conf:",
		"server { ssl_conf_command Groups X25519; }",
		"server { ssl_conf_command Options PrioritizeChaCha; }",
	}, "\n")
	in := inspectNginxDump(dump, ours)
	if !in.Included {
		t.Fatal("the helper's file was not found in the dump")
	}
	want := []string{"/etc/nginx/conf.d/shop.conf line 2", "/etc/nginx/conf.d/api.conf line 1"}
	if strings.Join(in.Elsewhere, "|") != strings.Join(want, "|") {
		t.Fatalf("elsewhere: %v, want %v", in.Elsewhere, want)
	}
	if in := inspectNginxDump(strings.Replace(dump, "# configuration file "+ours+":", "# another line", 1), ours); in.Included {
		t.Fatal("a dump without the helper's file was read as including it")
	}
	if in := inspectNginxDump("", ours); in.Included || len(in.Elsewhere) != 0 {
		t.Fatalf("empty dump: %+v", in)
	}
}

func TestOpenSSLTooOld(t *testing.T) {
	cases := []struct {
		out, version string
		old          bool
	}{
		{"nginx version: nginx/1.24.0 (Ubuntu)\nbuilt with OpenSSL 3.0.13 30 Jan 2024\nTLS SNI support enabled", "3.0.13", true},
		{"nginx version: nginx/1.18.0\nbuilt with OpenSSL 1.1.1f  31 Mar 2020", "1.1.1", true},
		{"nginx version: nginx/1.29.1\nbuilt with OpenSSL 3.5.0 8 Apr 2025", "3.5.0", false},
		{"nginx version: nginx/1.31.11\nbuilt with OpenSSL 3.6.4 1 Oct 2026", "3.6.4", false},
		// As printed by Homebrew's Nginx 1.31.11.
		{"nginx version: nginx/1.31.11\nbuilt by clang 21.0.0 (clang-2100.4.1.1)\nbuilt with OpenSSL 4.1.1 1 Dec 2026\nTLS SNI support enabled", "4.1.1", false},
		{"built with OpenSSL 3.0.2 15 Mar 2022 (running with OpenSSL 3.0.13 30 Jan 2024)", "3.0.2", true},
		{"built with OpenSSL 3.0.13 30 Jan 2024\nrunning with OpenSSL 3.5.2 5 Aug 2025", "3.5.2", false},
		{"built with OpenSSL 3.5.2 5 Aug 2025\nrunning with OpenSSL 3.0.13 30 Jan 2024", "3.0.13", true},
		{"nginx version: nginx/1.27.0\nbuilt with BoringSSL", "", false},
		{"built with LibreSSL 3.9.2", "", false},
		{"", "", false},
	}
	for _, c := range cases {
		if v, old := opensslTooOld(c.out); v != c.version || old != c.old {
			t.Errorf("%q: got %q %v, want %q %v", c.out, v, old, c.version, c.old)
		}
	}
}

func TestKexJobsAndGrantsOfTheOtherKind(t *testing.T) {
	now := time.Now()
	kex := &Grant{Kind: KindKeyExchange, Version: 1, GrantID: "grt_kex", BindingID: "bnd_kex_shop", ExpiresAt: now.Add(time.Hour)}
	cert := &Grant{Kind: KindCertificate, Version: 1, GrantID: "grt_kex", BindingID: "bnd_kex_shop", ExpiresAt: now.Add(time.Hour)}
	job := func(kind, step string) *Job {
		return &Job{JobID: "job_1", BindingID: "bnd_kex_shop", GrantID: "grt_kex", GrantVersion: 1, Kind: kind, Step: step, Trigger: "manual", LeaseExpiresAt: now.Add(time.Minute)}
	}
	cases := []struct {
		name string
		err  error
		want string
	}{
		{"certificate job, key exchange grant", CheckJob(job(KindCertificate, "DEPLOY"), kex, now), "the grant on record is a key_exchange grant"},
		{"key exchange job, certificate grant", CheckJob(job(KindKeyExchange, "DEPLOY"), cert, now), "the grant on record is a certificate grant"},
		{"key exchange job with a key step", CheckJob(job(KindKeyExchange, "GENERATE_KEY_AND_CSR"), kex, now), "has no step GENERATE_KEY_AND_CSR"},
		{"key exchange job with an order step", CheckJob(job(KindKeyExchange, "ORDER"), kex, now), "has no step ORDER"},
	}
	for _, c := range cases {
		if c.err == nil || !strings.Contains(c.err.Error(), c.want) {
			t.Errorf("%s: got %v, want %q", c.name, c.err, c.want)
		}
	}
	for _, step := range []string{"DEPLOY", "VERIFY", "CLEANUP"} {
		if err := CheckJob(job(KindKeyExchange, step), kex, now); err != nil {
			t.Errorf("%s: %v", step, err)
		}
	}
	// No runner is named by a key exchange grant, so none may act on it.
	if err := kex.AuthorizesDevice("", "runner", strings.Repeat("a", 64)); err == nil {
		t.Error("a runner was authorized by a key exchange grant")
	}
}

func TestProbeKexWithNothingListening(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	p := ProbeKex(context.Background(), addr, "shop.example.com", []tls.CurveID{groupX25519MLKEM768})
	if p.Connected || p.Refused || p.Err == nil {
		t.Fatalf("probe of a closed port: %+v", p)
	}
}
