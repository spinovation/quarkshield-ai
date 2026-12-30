package clm

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// testCA issues certificates for the install tests. Nothing trusts it.
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newTestCA(t *testing.T) *testCA {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Install test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return &testCA{c, key}
}

func (ca *testCA) issue(t *testing.T, pub crypto.PublicKey, life time.Duration, names ...string) string {
	t.Helper()
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(life), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, pub, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})) + string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw}))
}

// fakeService is a TLS listener that stands in for a web server. Like Nginx, it loads
// the certificate from current/ only when it is reloaded.
type fakeService struct {
	ln      net.Listener
	current string
	mu      sync.Mutex
	loaded  *tls.Certificate
	marker  string // the reload command touches this file; the service loads when it appears
	stuck   bool   // a reload does nothing
}

func (s *fakeService) load() {
	c, err := tls.LoadX509KeyPair(filepath.Join(s.current, "fullchain.pem"), filepath.Join(s.current, "privkey.pem"))
	if err == nil {
		s.loaded = &c
	}
}

func newFakeService(t *testing.T, dir, binding string) *fakeService {
	t.Helper()
	s := &fakeService{current: filepath.Join(BindingDir(dir, binding), "current"), marker: filepath.Join(dir, "reload.marker")}
	cfg := &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if _, err := os.Stat(s.marker); err == nil {
			_ = os.Remove(s.marker)
			if !s.stuck {
				s.load()
			}
		}
		if s.loaded == nil {
			return nil, fmt.Errorf("no certificate loaded")
		}
		return s.loaded, nil
	}}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	s.ln = ln
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _ = c.(*tls.Conn).Handshake(); _ = c.Close() }()
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return s
}

// installSetup is one helper host: a directory, a grant, a service and a job with its key.
type installSetup struct {
	dir   string
	g     *Grant
	svc   *fakeService
	ca    *testCA
	job   *Job
	key   crypto.Signer
	chain string
	opt   InstallOptions
}

// script writes a small shell program that fails while current points at a version in failFor.
func script(t *testing.T, dir, name, current string, touch string, failFor ...string) []string {
	t.Helper()
	body := "#!/bin/sh\n"
	for _, v := range failFor {
		body += fmt.Sprintf("case \"$(readlink %q)\" in *%s) echo 'emerg: refused for the test' >&2; exit 1;; esac\n", current, v)
	}
	if touch != "" {
		body += fmt.Sprintf(": > %q\n", touch)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	return []string{path}
}

func newInstallSetup(t *testing.T, action string, adopt bool, testFails, reloadFails []string) *installSetup {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the reload actions are not available on Windows")
	}
	s := &installSetup{dir: t.TempDir(), ca: newTestCA(t), job: stepJob("DEPLOY")}
	s.svc = newFakeService(t, s.dir, s.job.BindingID)
	s.g = stepGrant(t, nil, func(m map[string]interface{}) {
		m["target"] = map[string]interface{}{"action": action,
			"verify": map[string]interface{}{"address": s.svc.ln.Addr().String(), "sni": "portal.example.com"}}
	})
	if action != "none" {
		cfg, _ := json.Marshal(HelperConfig{Actions: map[string]*ActionCommands{action: {
			Test:   script(t, s.dir, "test.sh", s.svc.current, "", testFails...),
			Reload: script(t, s.dir, "reload.sh", s.svc.current, s.svc.marker, reloadFails...)}}})
		if err := os.WriteFile(filepath.Join(s.dir, "helper.json"), cfg, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if adopt {
		oldKey, _ := GenerateCertKey(ProfilePublicDefault)
		oldPEM, _ := MarshalKeyPEM(oldKey)
		if _, err := Adopt(s.dir, s.job.BindingID, []byte(s.ca.issue(t, oldKey.Public(), time.Hour, "portal.example.com")), oldPEM, time.Now()); err != nil {
			t.Fatal(err)
		}
		s.svc.load() // the customer reloaded the service once after adopting
		// The adopted certificate is what the helper reports as installed.
		certPEM, fp, err := InstalledCertPEM(s.dir, s.job.BindingID)
		if err != nil || len(fp) != 64 || strings.Count(certPEM, "BEGIN CERTIFICATE") != 1 {
			t.Fatalf("installed certificate after adoption: %q %q %v", certPEM, fp, err)
		}
	}
	if _, err := GenerateKeyAndCSR(s.dir, s.job, s.g); err != nil {
		t.Fatal(err)
	}
	keyPEM, _ := os.ReadFile(filepath.Join(PendingDir(s.dir, s.job), "key.pem"))
	s.key, _ = ParseKeyPEM(keyPEM)
	s.chain = s.ca.issue(t, s.key.Public(), 24*time.Hour, "portal.example.com", "*.apps.example.com")
	s.opt = InstallOptions{Wait: 600 * time.Millisecond, Interval: 10 * time.Millisecond}
	return s
}

func (s *installSetup) current(t *testing.T) string {
	t.Helper()
	v, err := currentVersion(BindingDir(s.dir, s.job.BindingID))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func (s *installSetup) served(t *testing.T) string {
	t.Helper()
	fp, err := ProbeListener(context.Background(), s.g.Target.VerifyAddress, "portal.example.com")
	if err != nil {
		return "none: " + err.Error()
	}
	return fp
}

func (s *installSetup) fingerprint(t *testing.T, version string) string {
	t.Helper()
	leaf, err := versionLeaf(BindingDir(s.dir, s.job.BindingID), version)
	if err != nil {
		t.Fatal(err)
	}
	return fingerprintOf(leaf)
}

func wantOutcome(t *testing.T, out Outcome, result, code string) {
	t.Helper()
	if out.Result != result || out.Code != code {
		t.Fatalf("got %s/%s (%s), want %s/%s", out.Result, out.Code, out.Message, result, code)
	}
	if out.Result != "done" && (out.Message == "" || strings.Contains(out.Message, "PRIVATE")) {
		t.Fatalf("message: %q", out.Message)
	}
}

func exists(path string) bool { _, err := os.Lstat(path); return err == nil }

func TestInstallVerifyCleanup(t *testing.T) {
	for _, action := range []string{"nginx.reload", "apache.reload"} {
		t.Run(action, func(t *testing.T) {
			s := newInstallSetup(t, action, true, nil, nil)
			ctx := context.Background()
			oldFP := s.fingerprint(t, "0001")
			if s.served(t) != oldFP {
				t.Fatal("the service does not start with the adopted certificate")
			}
			out := Deploy(ctx, s.dir, s.job, s.g, s.chain, s.opt)
			wantOutcome(t, out, "done", "")
			if s.current(t) != "0002" || out.Fingerprint != s.fingerprint(t, "0002") {
				t.Fatal("the new version is not current")
			}
			bdir := BindingDir(s.dir, s.job.BindingID)
			if info, _ := os.Stat(filepath.Join(bdir, "versions", "0002", "privkey.pem")); info == nil || info.Mode().Perm() != 0o600 {
				t.Fatal("the installed key is not owner-only")
			}
			// A second run of the step (its report was lost) changes nothing.
			again := Deploy(ctx, s.dir, s.job, s.g, s.chain, s.opt)
			wantOutcome(t, again, "done", "")
			if v, _ := listVersions(bdir); len(v) != 2 {
				t.Fatalf("versions after a second run: %v", v)
			}
			out = Verify(ctx, s.dir, s.job, s.g, s.opt)
			wantOutcome(t, out, "done", "")
			if s.served(t) != out.Fingerprint || out.Fingerprint == oldFP {
				t.Fatal("the service does not present the new certificate")
			}
			wantOutcome(t, Cleanup(s.dir, s.job, s.opt), "done", "")
			if exists(PendingDir(s.dir, s.job)) {
				t.Fatal("the copy of the key kept during the order is still there")
			}
			if !exists(filepath.Join(bdir, "versions", "0001")) {
				t.Fatal("the previous version was removed at once; it is kept for a roll back")
			}
			// After the keep time the previous version, and its key, are removed.
			if err := PruneVersions(s.dir, s.job.BindingID, time.Now().Add(KeepPrevious+time.Hour)); err != nil {
				t.Fatal(err)
			}
			if exists(filepath.Join(bdir, "versions", "0001")) || !exists(filepath.Join(bdir, "versions", "0002")) {
				t.Fatal("pruning did not leave exactly the current version")
			}
		})
	}
}

func TestConfigTestFailsKeepsOldCertificate(t *testing.T) {
	s := newInstallSetup(t, "nginx.reload", true, []string{"0002"}, nil)
	oldFP := s.served(t)
	out := Deploy(context.Background(), s.dir, s.job, s.g, s.chain, s.opt)
	wantOutcome(t, out, "rolled_back", "config_test_failed")
	if !strings.Contains(out.Message, "refused for the test") {
		t.Fatalf("the message does not carry the service's own words: %q", out.Message)
	}
	bdir := BindingDir(s.dir, s.job.BindingID)
	if s.current(t) != "0001" || exists(filepath.Join(bdir, "versions", "0002")) || exists(PendingDir(s.dir, s.job)) {
		t.Fatal("the failed version or its key was left behind")
	}
	if exists(s.svc.marker) || s.served(t) != oldFP {
		t.Fatal("the service was reloaded, or stopped presenting the old certificate")
	}
}

func TestReloadFailsPutsOldCertificateBack(t *testing.T) {
	s := newInstallSetup(t, "apache.reload", true, nil, []string{"0002"})
	oldFP := s.served(t)
	out := Deploy(context.Background(), s.dir, s.job, s.g, s.chain, s.opt)
	wantOutcome(t, out, "rolled_back", "reload_failed")
	if s.current(t) != "0001" || s.served(t) != oldFP {
		t.Fatal("the old certificate is not back in place and served")
	}
}

func TestReloadFailsBothWaysNeedsAttention(t *testing.T) {
	s := newInstallSetup(t, "nginx.reload", true, nil, []string{"0001", "0002"})
	out := Deploy(context.Background(), s.dir, s.job, s.g, s.chain, s.opt)
	wantOutcome(t, out, "needs_attention", "reload_failed")
	if s.current(t) != "0001" {
		t.Fatal("the link was not put back")
	}
}

func TestVerifyFailsRollsBack(t *testing.T) {
	s := newInstallSetup(t, "nginx.reload", true, nil, nil)
	ctx := context.Background()
	oldFP := s.served(t)
	s.svc.stuck = true // the reload command works, but the service keeps the old certificate
	wantOutcome(t, Deploy(ctx, s.dir, s.job, s.g, s.chain, s.opt), "done", "")
	out := Verify(ctx, s.dir, s.job, s.g, s.opt)
	wantOutcome(t, out, "rolled_back", "verify_failed")
	bdir := BindingDir(s.dir, s.job.BindingID)
	if s.current(t) != "0001" || s.served(t) != oldFP || exists(filepath.Join(bdir, "versions", "0002")) || exists(PendingDir(s.dir, s.job)) {
		t.Fatal("the roll back did not restore the old state")
	}
}

func TestVerifyFailsAndOldCertificateNotServedNeedsAttention(t *testing.T) {
	s := newInstallSetup(t, "nginx.reload", true, nil, nil)
	ctx := context.Background()
	wantOutcome(t, Deploy(ctx, s.dir, s.job, s.g, s.chain, s.opt), "done", "")
	// The service now presents a certificate that is neither the old nor the new one.
	otherKey, _ := GenerateCertKey(ProfilePublicDefault)
	otherPEM, _ := MarshalKeyPEM(otherKey)
	other, _ := tls.X509KeyPair([]byte(s.ca.issue(t, otherKey.Public(), time.Hour, "portal.example.com")), otherPEM)
	s.svc.mu.Lock()
	s.svc.loaded, s.svc.stuck = &other, true
	_ = os.Remove(s.svc.marker)
	s.svc.mu.Unlock()
	out := Verify(ctx, s.dir, s.job, s.g, s.opt)
	wantOutcome(t, out, "needs_attention", "rollback_not_confirmed")
	if s.current(t) != "0001" {
		t.Fatal("the link was not put back")
	}
}

func TestVerifyFailsWithExpiredPreviousIsNotRolledBack(t *testing.T) {
	s := newInstallSetup(t, "nginx.reload", true, nil, nil)
	ctx := context.Background()
	s.svc.stuck = true
	wantOutcome(t, Deploy(ctx, s.dir, s.job, s.g, s.chain, s.opt), "done", "")
	opt := s.opt
	opt.Now = func() time.Time { return time.Now().Add(2 * time.Hour) } // the adopted certificate lasted one hour
	out := Verify(ctx, s.dir, s.job, s.g, opt)
	wantOutcome(t, out, "needs_attention", "verify_failed")
	if !strings.Contains(out.Message, "expired") || s.current(t) != "0002" {
		t.Fatalf("an expired certificate was put back, or the reason is missing: %q", out.Message)
	}
}

func TestFirstInstallWithoutAdoption(t *testing.T) {
	s := newInstallSetup(t, "nginx.reload", false, nil, nil)
	ctx := context.Background()
	wantOutcome(t, Deploy(ctx, s.dir, s.job, s.g, s.chain, s.opt), "done", "")
	wantOutcome(t, Verify(ctx, s.dir, s.job, s.g, s.opt), "done", "")
	wantOutcome(t, Cleanup(s.dir, s.job, s.opt), "done", "")
	if s.current(t) != "0001" {
		t.Fatal("the first version is not current")
	}

	// With nothing to go back to, a failed check is for a person.
	s2 := newInstallSetup(t, "nginx.reload", false, nil, nil)
	s2.svc.stuck = true
	wantOutcome(t, Deploy(ctx, s2.dir, s2.job, s2.g, s2.chain, s2.opt), "done", "")
	wantOutcome(t, Verify(ctx, s2.dir, s2.job, s2.g, s2.opt), "needs_attention", "verify_failed")

	// A failed configuration test with nothing before it removes the link again.
	s3 := newInstallSetup(t, "nginx.reload", false, []string{"0001"}, nil)
	wantOutcome(t, Deploy(ctx, s3.dir, s3.job, s3.g, s3.chain, s3.opt), "rolled_back", "config_test_failed")
	if exists(s3.svc.current) {
		t.Fatal("the link was left pointing at a removed version")
	}
}

func TestActionNoneWritesFilesOnly(t *testing.T) {
	s := newInstallSetup(t, "none", true, nil, nil)
	ctx := context.Background()
	oldFP := s.served(t)
	wantOutcome(t, Deploy(ctx, s.dir, s.job, s.g, s.chain, s.opt), "done", "")
	out := Verify(ctx, s.dir, s.job, s.g, s.opt)
	wantOutcome(t, out, "done", "")
	if s.current(t) != "0002" || s.served(t) != oldFP {
		t.Fatal("the files were not switched, or the service was touched")
	}
}

func TestDeployRefusals(t *testing.T) {
	ctx := context.Background()
	// A certificate for another key.
	s := newInstallSetup(t, "nginx.reload", true, nil, nil)
	otherKey, _ := GenerateCertKey(ProfilePublicDefault)
	out := Deploy(ctx, s.dir, s.job, s.g, s.ca.issue(t, otherKey.Public(), time.Hour, "portal.example.com"), s.opt)
	wantOutcome(t, out, "rolled_back", "certificate_not_as_granted")
	// A certificate with a name the grant does not allow.
	s = newInstallSetup(t, "nginx.reload", true, nil, nil)
	out = Deploy(ctx, s.dir, s.job, s.g, s.ca.issue(t, s.key.Public(), time.Hour, "portal.example.com", "evil.example.net"), s.opt)
	wantOutcome(t, out, "rolled_back", "certificate_not_as_granted")
	if s.current(t) != "0001" || exists(PendingDir(s.dir, s.job)) {
		t.Fatal("something was changed, or the unused key was kept")
	}
	// No key for the job on this host.
	s = newInstallSetup(t, "nginx.reload", true, nil, nil)
	_ = os.RemoveAll(PendingDir(s.dir, s.job))
	wantOutcome(t, Deploy(ctx, s.dir, s.job, s.g, s.chain, s.opt), "rolled_back", "key_missing")
	// A current link this tool did not make.
	s = newInstallSetup(t, "nginx.reload", true, nil, nil)
	_ = os.Remove(s.svc.current)
	_ = os.Symlink("/etc/ssl", s.svc.current)
	wantOutcome(t, Deploy(ctx, s.dir, s.job, s.g, s.chain, s.opt), "needs_attention", "files_not_as_expected")
	// Settings on the host that cannot be used: tried again later, the certificate is kept.
	s = newInstallSetup(t, "nginx.reload", true, nil, nil)
	_ = os.Chmod(filepath.Join(s.dir, "helper.json"), 0o666)
	wantOutcome(t, Deploy(ctx, s.dir, s.job, s.g, s.chain, s.opt), "retry", "action_not_available")
	if !exists(PendingDir(s.dir, s.job)) || s.current(t) != "0001" {
		t.Fatal("the key was dropped, or something was switched")
	}
	// Verify and cleanup for a job this host never installed.
	wantOutcome(t, Verify(ctx, s.dir, s.job, s.g, s.opt), "needs_attention", "files_not_as_expected")
	wantOutcome(t, Cleanup(s.dir, s.job, s.opt), "needs_attention", "files_not_as_expected")
}

func TestHelperConfigAndAdoptAreStrict(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file modes")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "helper.json")
	good := `{"actions":{"nginx.reload":{"test":["/usr/sbin/nginx","-t"],"reload":["/usr/bin/systemctl","reload","nginx"]}}}`
	for _, text := range []string{
		`not json`,
		strings.Replace(good, `"nginx.reload"`, `"shell.run"`, 1),
		strings.Replace(good, `"/usr/sbin/nginx"`, `"nginx"`, 1),
		strings.Replace(good, `"reload":["/usr/bin/systemctl","reload","nginx"]`, `"reload":[]`, 1),
		strings.Replace(good, `"actions"`, `"commands"`, 1),
		strings.Replace(good, `"test"`, `"shell":"rm -rf /","test"`, 1),
	} {
		_ = os.WriteFile(path, []byte(text), 0o600)
		if _, err := LoadHelperConfig(path); err == nil {
			t.Errorf("accepted: %s", text)
		}
	}
	_ = os.WriteFile(path, []byte(good), 0o600)
	if _, err := LoadHelperConfig(path); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(path, 0o664)
	if _, err := LoadHelperConfig(path); err == nil {
		t.Fatal("a settings file other users can change was accepted")
	}
	if cfg, err := LoadHelperConfig(filepath.Join(dir, "absent.json")); err != nil || len(cfg.Actions) != 0 {
		t.Fatal("a missing file is not an error")
	}

	ca := newTestCA(t)
	key, _ := GenerateCertKey(ProfilePublicDefault)
	keyPEM, _ := MarshalKeyPEM(key)
	other, _ := GenerateCertKey(ProfilePublicDefault)
	now := time.Now()
	if _, err := Adopt(dir, "bnd_a", []byte(ca.issue(t, other.Public(), time.Hour, "a.example.com")), keyPEM, now); err == nil {
		t.Fatal("a key that does not belong to the certificate was adopted")
	}
	if _, err := Adopt(dir, "bnd_a", []byte(ca.issue(t, key.Public(), time.Hour, "a.example.com")), keyPEM, now.Add(3*time.Hour)); err == nil {
		t.Fatal("an expired certificate was adopted")
	}
	if _, err := Adopt(dir, "bnd_a", keyPEM, keyPEM, now); err == nil {
		t.Fatal("a file with no certificate was adopted")
	}
	chain := []byte(ca.issue(t, key.Public(), time.Hour, "a.example.com"))
	current, err := Adopt(dir, "bnd_a", chain, keyPEM, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tls.LoadX509KeyPair(filepath.Join(current, "fullchain.pem"), filepath.Join(current, "privkey.pem")); err != nil {
		t.Fatalf("the adopted pair cannot be loaded through the current link: %v", err)
	}
	if _, err := Adopt(dir, "bnd_a", chain, keyPEM, now); err == nil {
		t.Fatal("a second adoption overwrote the first")
	}
}
