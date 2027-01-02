package clm

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"quarkshield-scanner/clm/clmtest"
)

// With the reason key_compromise the helper writes the old certificate down before it
// switches, and from then on never points the service's files back at it.

func compromisedOpt(s *installSetup) InstallOptions {
	opt := s.opt
	opt.OldKeyCompromised = true
	return opt
}

func TestEmergencyInstallDropsTheCompromisedKey(t *testing.T) {
	s := newInstallSetup(t, "nginx.reload", true, nil, nil)
	ctx := context.Background()
	oldFP := s.served(t)
	opt := compromisedOpt(s)
	wantOutcome(t, Deploy(ctx, s.dir, s.job, s.g, s.chain, opt), "done", "")
	if !isCompromised(s.dir, s.job.BindingID, oldFP) {
		t.Fatal("the replaced certificate was not recorded as compromised")
	}
	if info, err := os.Stat(filepath.Join(s.dir, "compromised", s.job.BindingID+".json")); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the list is missing or readable by others: %v", err)
	}
	// A second run of the step (its report was lost) changes nothing.
	wantOutcome(t, Deploy(ctx, s.dir, s.job, s.g, s.chain, opt), "done", "")
	wantOutcome(t, Verify(ctx, s.dir, s.job, s.g, opt), "done", "")
	wantOutcome(t, Cleanup(s.dir, s.job, opt), "done", "")
	bdir := BindingDir(s.dir, s.job.BindingID)
	if s.current(t) != "0002" || exists(filepath.Join(bdir, "versions", "0001")) {
		t.Fatal("the version with the compromised key was kept on the host")
	}
	if isRevoked(s.dir, s.job.BindingID, oldFP) {
		t.Fatal("a compromised certificate was recorded as revoked; only a revocation order does that")
	}
}

func TestOrdinaryInstallRecordsNothingAsCompromised(t *testing.T) {
	s := newInstallSetup(t, "nginx.reload", true, nil, nil)
	oldFP := s.served(t)
	wantOutcome(t, Deploy(context.Background(), s.dir, s.job, s.g, s.chain, s.opt), "done", "")
	wantOutcome(t, Verify(context.Background(), s.dir, s.job, s.g, s.opt), "done", "")
	wantOutcome(t, Cleanup(s.dir, s.job, s.opt), "done", "")
	if isCompromised(s.dir, s.job.BindingID, oldFP) || exists(filepath.Join(s.dir, "compromised")) {
		t.Fatal("an ordinary renewal recorded a certificate as compromised")
	}
	if !exists(filepath.Join(BindingDir(s.dir, s.job.BindingID), "versions", "0001")) {
		t.Fatal("an ordinary renewal did not keep the previous version")
	}
}

func TestEmergencyVerifyFailsAndCompromisedKeyIsNotPutBack(t *testing.T) {
	s := newInstallSetup(t, "nginx.reload", true, nil, nil)
	ctx := context.Background()
	s.svc.stuck = true // the reload command works, but the service keeps the old certificate
	opt := compromisedOpt(s)
	wantOutcome(t, Deploy(ctx, s.dir, s.job, s.g, s.chain, opt), "done", "")
	// The check runs with plain options: the list on the host decides, not the caller.
	out := Verify(ctx, s.dir, s.job, s.g, s.opt)
	wantOutcome(t, out, "needs_attention", "old_key_compromised")
	if s.current(t) != "0002" || !strings.Contains(out.Message, "was not put back") {
		t.Fatalf("a compromised certificate was put back, or the reason is missing: %s %q", s.current(t), out.Message)
	}
}

func TestEmergencyConfigTestFailsAndCompromisedKeyIsNotPutBack(t *testing.T) {
	s := newInstallSetup(t, "nginx.reload", true, []string{"0002"}, nil)
	oldFP := s.served(t)
	out := Deploy(context.Background(), s.dir, s.job, s.g, s.chain, compromisedOpt(s))
	wantOutcome(t, out, "needs_attention", "old_key_compromised")
	if s.current(t) != "0002" || s.served(t) != oldFP || !strings.Contains(out.Message, "still runs with the old certificate") {
		t.Fatalf("state after the failed test: %s %q", s.current(t), out.Message)
	}
	if !exists(filepath.Join(BindingDir(s.dir, s.job.BindingID), "versions", "0002")) {
		t.Fatal("the new certificate's files were removed")
	}
}

func TestEmergencyReloadFailsAndCompromisedKeyIsNotPutBack(t *testing.T) {
	s := newInstallSetup(t, "nginx.reload", true, nil, []string{"0002"})
	out := Deploy(context.Background(), s.dir, s.job, s.g, s.chain, compromisedOpt(s))
	wantOutcome(t, out, "needs_attention", "old_key_compromised")
	if s.current(t) != "0002" || !strings.Contains(out.Message, "files are in place") {
		t.Fatalf("state after the failed reload: %s %q", s.current(t), out.Message)
	}
}

// A later, ordinary renewal still does not go back to a certificate once recorded.
func TestCompromisedListOutlivesTheEmergencyJob(t *testing.T) {
	s := newInstallSetup(t, "nginx.reload", true, nil, nil)
	if err := saveMarked(s.dir, "compromised", s.job.BindingID, []string{s.served(t)}); err != nil {
		t.Fatal(err)
	}
	s.svc.stuck = true
	ctx := context.Background()
	wantOutcome(t, Deploy(ctx, s.dir, s.job, s.g, s.chain, s.opt), "done", "")
	wantOutcome(t, Verify(ctx, s.dir, s.job, s.g, s.opt), "needs_attention", "old_key_compromised")
}

func TestEmergencyOrderFromTheBackupCA(t *testing.T) {
	usual, backup := clmtest.NewFakeCA(), clmtest.NewFakeCA()
	defer usual.Close()
	defer backup.Close()
	names := func(m map[string]interface{}) { m["names"] = []interface{}{"portal.example.com"} }
	g := stepGrant(t, usual, func(m map[string]interface{}) {
		names(m)
		m["ca"].(map[string]interface{})["backup_connector"] = "backup-ca"
	})
	csrPEM, err := GenerateKeyAndCSR(t.TempDir(), stepJob("GENERATE_KEY_AND_CSR"), g)
	if err != nil {
		t.Fatal(err)
	}
	// The runner has both connectors. The second one is written the way the first is.
	dir := runnerDir(t, usual, nil)
	other := runnerDir(t, backup, nil)
	var a, b RunnerConfig
	for path, into := range map[string]*RunnerConfig{filepath.Join(dir, "runner.json"): &a, filepath.Join(other, "runner.json"): &b} {
		data, _ := os.ReadFile(path)
		if err := json.Unmarshal(data, into); err != nil {
			t.Fatal(err)
		}
	}
	a.Connectors["backup-ca"] = b.Connectors["pretend-ca"]
	out, _ := json.Marshal(a)
	if err := os.WriteFile(filepath.Join(dir, "runner.json"), out, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	issued, err := Order(ctx, dir, stepJob("ORDER"), g, csrPEM, OrderOptions{Resolver: backup.Resolver(), PollInterval: 5 * time.Millisecond, UseBackupCA: true})
	if err != nil {
		t.Fatal(err)
	}
	if backup.OrdersPlaced != 1 || usual.OrdersPlaced != 0 {
		t.Fatalf("orders: usual %d, backup %d", usual.OrdersPlaced, backup.OrdersPlaced)
	}
	if !exists(filepath.Join(dir, "acme", "backup-ca.account.key")) || exists(filepath.Join(dir, "acme", "pretend-ca.account.key")) {
		t.Fatal("the order did not use the backup connector's own account")
	}
	if len(issued.FingerprintSHA256) != 64 {
		t.Fatal("no certificate")
	}

	// Refused when the grant names no backup, or the runner does not have it.
	plain := stepGrant(t, usual, names)
	if _, err := Order(ctx, dir, stepJob("ORDER"), plain, csrPEM, OrderOptions{Resolver: backup.Resolver(), UseBackupCA: true}); stepCode(err) != "no_backup_ca" {
		t.Fatalf("grant without a backup: %v", err)
	}
	missing := stepGrant(t, usual, func(m map[string]interface{}) {
		names(m)
		m["ca"].(map[string]interface{})["backup_connector"] = "somewhere-else"
	})
	if _, err := Order(ctx, dir, stepJob("ORDER"), missing, csrPEM, OrderOptions{Resolver: backup.Resolver(), UseBackupCA: true}); stepCode(err) != "connector_unknown" {
		t.Fatalf("backup the runner does not have: %v", err)
	}
	if backup.OrdersPlaced != 1 || usual.OrdersPlaced != 0 {
		t.Fatalf("a refused order reached a CA: usual %d, backup %d", usual.OrdersPlaced, backup.OrdersPlaced)
	}
}

func TestDescribeEmergency(t *testing.T) {
	e, err := ParseEmergency(must(t, goodEmergency()))
	if err != nil {
		t.Fatal(err)
	}
	g, err := ParseGrant(must(t, goodGrant()))
	if err != nil {
		t.Fatal(err)
	}
	text := DescribeEmergency(e, []*Grant{g})
	for _, want := range []string{"emg_01", "key_compromise", "never put back", "maintenance windows", "bnd_web04_portal", "grt_01 v3", strings.Join(g.Names, ", ")} {
		if !strings.Contains(text, want) {
			t.Errorf("the text the approver reads does not hold %q:\n%s", want, text)
		}
	}
	// The body the approver signs reads back as the same order.
	body, err := e.Body()
	if err != nil {
		t.Fatal(err)
	}
	again, err := ParseEmergency(body)
	if err != nil || again.BodySHA256 != e.BodySHA256 {
		t.Fatalf("the order does not round-trip: %v", err)
	}
	if !strings.HasPrefix(NewEmergencyID(), "emg_") || !idRe.MatchString(NewEmergencyID()) {
		t.Fatal("order id")
	}
}
