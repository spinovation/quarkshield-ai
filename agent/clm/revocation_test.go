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

// orderFor makes a revocation order for a certificate issued by the pretend CA.
func orderFor(t *testing.T, ca *clmtest.FakeCA, certPEM string, change func(*Revocation)) *Revocation {
	t.Helper()
	fp, serial, summary, err := DescribeCertificate(certPEM)
	if err != nil || !strings.Contains(summary, "portal.example.com") {
		t.Fatalf("describe: %q %v", summary, err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	r := &Revocation{OrderID: NewRevocationID(), Tenant: "examplecorp", BindingID: "bnd_web04_portal", FingerprintSHA256: fp, Serial: serial,
		Reason: "key_compromise", CA: GrantCA{Connector: "pretend-ca", DirectoryURL: ca.DirectoryURL()}, IssuedAt: now, ExpiresAt: now.Add(7 * 24 * time.Hour)}
	if change != nil {
		change(r)
	}
	body, err := r.Body()
	if err != nil {
		t.Fatal(err)
	}
	// Through the signature and the parser, as a runner receives it.
	out, err := VerifyRevocation(Sign(approver, body), pubOf(approver))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// issueFromPretendCA orders one certificate and returns the runner directory and chain.
func issueFromPretendCA(t *testing.T, ca *clmtest.FakeCA) (dir, chain string, g *Grant) {
	t.Helper()
	g = stepGrant(t, ca, nil)
	csrPEM, err := GenerateKeyAndCSR(t.TempDir(), stepJob("GENERATE_KEY_AND_CSR"), g)
	if err != nil {
		t.Fatal(err)
	}
	dir = runnerDir(t, ca, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	issued, err := Order(ctx, dir, stepJob("ORDER"), g, csrPEM, OrderOptions{Resolver: ca.Resolver(), PollInterval: 5 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	return dir, issued.ChainPEM, g
}

func TestRevokeAtPretendCA(t *testing.T) {
	ca := clmtest.NewFakeCA()
	defer ca.Close()
	ca.BadNonceOnce = true
	dir, chain, g := issueFromPretendCA(t, ca)
	order := orderFor(t, ca, chain, nil)
	if err := CheckRevocationForRunner(order, g, "examplecorp", KeyID(pubOf(runner)), chain, time.Now()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	res, err := Revoke(ctx, dir, order, chain)
	if err != nil || res.AlreadyRevoked {
		t.Fatalf("revoke: %+v %v", res, err)
	}
	if reason, ok := ca.Revoked[order.FingerprintSHA256]; !ok || reason != 1 {
		t.Fatalf("the CA did not record a key compromise revocation: %v", ca.Revoked)
	}
	// The authority accepted the request, but has not published it yet.
	ca.HoldList = true
	if c := CheckRevocationPublished(ctx, chain, nil, time.Now()); c.Outcome != RevocationNotYet || c.SourceURL != ca.Lists.URL+"/list.crl" {
		t.Fatalf("before publication: %+v", c)
	}
	// Now it has. The leaf alone is enough: the issuer is fetched from the address it names.
	ca.HoldList = false
	leafOnly := chain[:strings.Index(chain, "-----END CERTIFICATE-----")+len("-----END CERTIFICATE-----\n")]
	for _, text := range []string{chain, leafOnly} {
		c := CheckRevocationPublished(ctx, text, nil, time.Now())
		if c.Outcome != RevocationConfirmed || c.RevokedAt.IsZero() || time.Since(c.RevokedAt) > time.Hour {
			t.Fatalf("after publication: %+v", c)
		}
	}
	// A second request for the same certificate is the outcome asked for, not a failure.
	res, err = Revoke(ctx, dir, order, chain)
	if err != nil || !res.AlreadyRevoked {
		t.Fatalf("second revoke: %+v %v", res, err)
	}
	// No new account was made along the way.
	if ca.AccountsCreated != 1 {
		t.Fatalf("accounts created: %d", ca.AccountsCreated)
	}
	// A certificate of the same CA that was not revoked is not in the list.
	_, other, _ := issueFromPretendCA(t, ca)
	if c := CheckRevocationPublished(ctx, other, nil, time.Now()); c.Outcome != RevocationNotYet {
		t.Fatalf("a certificate that was not revoked: %+v", c)
	}
}

func TestRevokeRefusals(t *testing.T) {
	ca := clmtest.NewFakeCA()
	defer ca.Close()
	dir, chain, g := issueFromPretendCA(t, ca)
	order := orderFor(t, ca, chain, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// Another certificate than the one the order names.
	_, other, _ := issueFromPretendCA(t, ca)
	if _, err := Revoke(ctx, dir, order, other); stepCode(err) != "certificate_not_as_ordered" {
		t.Fatalf("another certificate: %v", err)
	}
	// A runner that never ordered from this CA has no account and makes none.
	fresh := runnerDir(t, ca, nil)
	before := ca.AccountsCreated
	if _, err := Revoke(ctx, fresh, order, chain); stepCode(err) != "no_account" || ca.AccountsCreated != before {
		t.Fatalf("runner without an account: %v", err)
	}
	// A runner with its own account, which did not order this certificate.
	_ = g
	otherDir, _, _ := issueFromPretendCA(t, ca)
	if _, err := Revoke(ctx, otherDir, order, chain); stepCode(err) != "ca_unauthorized" {
		t.Fatalf("another account: %v", err)
	}
	// The order names a CA address this runner does not have for the connector.
	moved := orderFor(t, ca, chain, func(r *Revocation) { r.CA.DirectoryURL = "https://acme.invalid/directory" })
	if _, err := Revoke(ctx, dir, moved, chain); stepCode(err) != "connector_mismatch" {
		t.Fatalf("connector mismatch: %v", err)
	}
	unknown := orderFor(t, ca, chain, func(r *Revocation) { r.CA.Connector = "elsewhere" })
	if _, err := Revoke(ctx, dir, unknown, chain); stepCode(err) != "connector_unknown" {
		t.Fatalf("unknown connector: %v", err)
	}
	// A private CA connector is refused in plain words.
	private := runnerDir(t, ca, func(c *ConnectorConfig) {
		token := filepath.Join(t.TempDir(), "vault.token")
		if err := os.WriteFile(token, []byte("hvs.test\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		c.Type, c.DNS, c.ContactEmail, c.TermsAgreed = "vault", DNSConfig{}, "", false
		c.DirectoryURL = ca.URL() + "/v1/pki/sign/web"
		c.Vault = &VaultConfig{TokenFile: token, TTL: "720h"}
	})
	atVault := orderFor(t, ca, chain, func(r *Revocation) { r.CA.DirectoryURL = ca.URL() + "/v1/pki/sign/web" })
	if _, err := Revoke(ctx, private, atVault, chain); stepCode(err) != "revocation_not_supported" {
		t.Fatalf("private CA: %v", err)
	}
	// A CA that takes no revocation requests.
	ca.NoRevoke = true
	if _, err := Revoke(ctx, dir, order, chain); err == nil || !strings.Contains(err.Error(), "does not take revocation requests") {
		t.Fatalf("CA without revocation: %v", err)
	}
	ca.NoRevoke = false
	if len(ca.Revoked) != 0 {
		t.Fatalf("something was revoked by a refused request: %v", ca.Revoked)
	}
}

func TestRevocationChecksForRunner(t *testing.T) {
	ca := clmtest.NewFakeCA()
	defer ca.Close()
	_, chain, g := issueFromPretendCA(t, ca)
	_, other, _ := issueFromPretendCA(t, ca)
	order := orderFor(t, ca, chain, nil)
	me := KeyID(pubOf(runner))
	now := time.Now()
	cases := []struct {
		name string
		err  error
		want string
	}{
		{"another tenant", CheckRevocationForRunner(order, g, "othercorp", me, chain, now), "different tenant"},
		{"no grant", CheckRevocationForRunner(order, nil, "examplecorp", me, chain, now), "no grant for the binding"},
		{"grant of another binding", CheckRevocationForRunner(orderFor(t, ca, chain, func(r *Revocation) { r.BindingID = "bnd_other" }), g, "examplecorp", me, chain, now), "no grant for the binding"},
		{"runner not named", CheckRevocationForRunner(order, g, "examplecorp", KeyID(pubOf(attacker)), chain, now), "does not name this device"},
		{"helper key", CheckRevocationForRunner(order, g, "examplecorp", KeyID(pubOf(helper)), chain, now), "does not name this device"},
		{"expired", CheckRevocationForRunner(order, g, "examplecorp", me, chain, now.Add(8*24*time.Hour)), "has expired"},
		{"another certificate", CheckRevocationForRunner(order, g, "examplecorp", me, other, now), "not the one the revocation order names"},
		{"no certificate", CheckRevocationForRunner(order, g, "examplecorp", me, "", now), "no certificate"},
	}
	for _, c := range cases {
		if c.err == nil || !strings.Contains(c.err.Error(), c.want) {
			t.Errorf("%s: got %v, want %q", c.name, c.err, c.want)
		}
	}
	// An order signed by someone else never reaches these checks.
	body, _ := order.Body()
	if _, err := VerifyRevocation(Sign(attacker, body), pubOf(approver)); err == nil {
		t.Fatal("an order signed by another key was accepted")
	}
	// A serial that does not match the certificate.
	wrong := orderFor(t, ca, chain, func(r *Revocation) { r.Serial = "1" })
	if err := wrong.CheckCertificate(chain); err == nil || !strings.Contains(err.Error(), "serial number") {
		t.Fatalf("wrong serial: %v", err)
	}
	// A CA certificate is not something an approver is offered to revoke.
	if _, _, _, err := DescribeCertificate(chain[strings.LastIndex(chain, "-----BEGIN"):]); err == nil {
		t.Fatal("a CA certificate was described for revocation")
	}
}

func TestRevokedListOnlyGrows(t *testing.T) {
	dir := t.TempDir()
	a, b := strings.Repeat("a1", 32), strings.Repeat("b2", 32)
	if err := SaveRevoked(dir, "bnd_web04_portal", []string{a, "not a fingerprint"}); err != nil {
		t.Fatal(err)
	}
	if err := SaveRevoked(dir, "bnd_web04_portal", []string{b}); err != nil {
		t.Fatal(err)
	}
	// The server stops sending the first order. It is still on record.
	if err := SaveRevoked(dir, "bnd_web04_portal", nil); err != nil {
		t.Fatal(err)
	}
	got, _ := json.Marshal(LoadRevoked(dir, "bnd_web04_portal"))
	if string(got) != `["`+a+`","`+b+`"]` {
		t.Fatalf("list: %s", got)
	}
	if info, err := os.Stat(filepath.Join(dir, "revoked", "bnd_web04_portal.json")); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("file: %v", err)
	}
	if isRevoked(dir, "bnd_other", a) || !isRevoked(dir, "bnd_web04_portal", a) {
		t.Fatal("the list of one binding was used for another")
	}
	if SaveRevoked(dir, "../escape", []string{a}) == nil || LoadRevoked(dir, "../escape") != nil {
		t.Fatal("a binding id that is a path was accepted")
	}
}

func TestVerifyFailsWithRevokedPreviousIsNotRolledBack(t *testing.T) {
	s := newInstallSetup(t, "nginx.reload", true, nil, nil)
	ctx := context.Background()
	if err := SaveRevoked(s.dir, s.job.BindingID, []string{s.served(t)}); err != nil {
		t.Fatal(err)
	}
	s.svc.stuck = true
	wantOutcome(t, Deploy(ctx, s.dir, s.job, s.g, s.chain, s.opt), "done", "")
	out := Verify(ctx, s.dir, s.job, s.g, s.opt)
	wantOutcome(t, out, "needs_attention", "old_certificate_revoked")
	if !strings.Contains(out.Message, "revoked") || s.current(t) != "0002" {
		t.Fatalf("a revoked certificate was put back, or the reason is missing: %q", out.Message)
	}
}

func TestConfigTestFailsWithRevokedPreviousNeedsAttention(t *testing.T) {
	s := newInstallSetup(t, "nginx.reload", true, []string{"0002"}, nil)
	if err := SaveRevoked(s.dir, s.job.BindingID, []string{s.served(t)}); err != nil {
		t.Fatal(err)
	}
	out := Deploy(context.Background(), s.dir, s.job, s.g, s.chain, s.opt)
	wantOutcome(t, out, "needs_attention", "old_certificate_revoked")
	// The service was not broken to make the point: it still runs with what it had.
	if s.current(t) != "0001" || !strings.Contains(out.Message, "needs a new certificate") {
		t.Fatalf("state after the failed test: %s %q", s.current(t), out.Message)
	}
}
