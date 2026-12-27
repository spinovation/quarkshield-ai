package clm

import (
	"context"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"quarkshield-scanner/clm/clmtest"
)

// The example of RFC 9773, section 4.1.
func TestARICertIDMatchesTheRFC(t *testing.T) {
	aki, _ := hex.DecodeString("69885B6B87464041E1B37B847BA0AE2CDE01C8D4")
	id, err := ARICertID(&x509.Certificate{AuthorityKeyId: aki, SerialNumber: big.NewInt(0x87654321)})
	if err != nil || id != "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE" {
		t.Fatalf("%q %v", id, err)
	}
	// A serial whose top bit is clear has no leading zero byte.
	if id, _ := ARICertID(&x509.Certificate{AuthorityKeyId: aki, SerialNumber: big.NewInt(0x7f)}); !strings.HasSuffix(id, ".fw") {
		t.Fatalf("%q", id)
	}
	for name, c := range map[string]*x509.Certificate{"no issuer key identifier": {SerialNumber: big.NewInt(5)},
		"no serial": {AuthorityKeyId: aki}, "a negative serial": {AuthorityKeyId: aki, SerialNumber: big.NewInt(-5)}} {
		if _, err := ARICertID(c); err == nil {
			t.Errorf("accepted: %s", name)
		}
	}
}

// cuttingResolver cancels the run when cut says so, at a DNS lookup.
type cuttingResolver struct {
	Resolver
	cut    func() bool
	cancel context.CancelFunc
}

func (c cuttingResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	if c.cut() {
		c.cancel()
		return nil, context.Canceled
	}
	return c.Resolver.LookupTXT(ctx, name)
}

type orderRun struct {
	t      *testing.T
	ca     *clmtest.FakeCA
	g      *Grant
	dir    string
	csrPEM string
	stages []string
}

func newOrderRun(t *testing.T, ca *clmtest.FakeCA, change func(map[string]interface{})) *orderRun {
	t.Helper()
	g := stepGrant(t, ca, change)
	csrPEM, err := GenerateKeyAndCSR(t.TempDir(), stepJob("GENERATE_KEY_AND_CSR"), g)
	if err != nil {
		t.Fatal(err)
	}
	return &orderRun{t: t, ca: ca, g: g, dir: runnerDir(t, ca, nil), csrPEM: csrPEM}
}

// order runs the ORDER step. stopAt, when set, cuts the run off at that stage, as a
// runner that is stopped or loses its connection would be.
func (r *orderRun) order(replacesPEM, stopAt string) (*IssuedCert, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	r.stages = nil
	return Order(ctx, r.dir, stepJob("ORDER"), r.g, r.csrPEM, OrderOptions{Resolver: r.ca.Resolver(), PollInterval: 5 * time.Millisecond, ReplacesPEM: replacesPEM,
		Progress: func(s string) {
			r.stages = append(r.stages, s)
			if s == stopAt {
				cancel()
			}
		}})
}

func (r *orderRun) notes() int {
	entries, _ := os.ReadDir(filepath.Join(r.dir, "acme", "orders"))
	return len(entries)
}

func TestRenewalWindowFromTheCA(t *testing.T) {
	ca := clmtest.NewFakeCA()
	defer ca.Close()
	r := newOrderRun(t, ca, nil)
	issued, err := r.order("", "")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	ca.ARIRetryAfter, ca.ARIExplanation = 21600, "https://ca.example/incidents/42"
	info, err := RenewalWindow(ctx, r.dir, r.g, issued.ChainPEM)
	if err != nil {
		t.Fatal(err)
	}
	life := issued.Leaf.NotAfter.Sub(issued.Leaf.NotBefore)
	if want := issued.Leaf.NotBefore.Add(life * 2 / 3); !info.WindowStart.Equal(want) || !info.WindowEnd.After(info.WindowStart) {
		t.Fatalf("window %s to %s, want a start of %s", info.WindowStart, info.WindowEnd, want)
	}
	if info.RetryAfter != 6*time.Hour || info.ExplanationURL != "https://ca.example/incidents/42" || ca.ARIRequests != 1 {
		t.Fatalf("%+v, %d requests", info, ca.ARIRequests)
	}
	// The CA moves the window, as it does when a certificate has to be replaced early.
	id := clmtest.ARIID(issued.Leaf)
	now := time.Now().UTC().Truncate(time.Second)
	ca.ARIWindows[id] = [2]time.Time{now.Add(-time.Hour), now.Add(time.Hour)}
	ca.ARIExplanation = "http://ca.example/not-https"
	if info, err = RenewalWindow(ctx, r.dir, r.g, issued.ChainPEM); err != nil || !info.WindowStart.Equal(now.Add(-time.Hour)) || info.ExplanationURL != "" {
		t.Fatalf("%+v %v", info, err)
	}
	// A window that ends before it starts is not passed on.
	ca.ARIWindows[id] = [2]time.Time{now, now.Add(-time.Hour)}
	if _, err = RenewalWindow(ctx, r.dir, r.g, issued.ChainPEM); err == nil || errors.Is(err, ErrNoRenewalInfo) {
		t.Fatalf("a window that runs backwards: %v", err)
	}
	delete(ca.ARIWindows, id)

	// Nothing is asked when the grant does not want it.
	before := ca.ARIRequests
	off := stepGrant(t, ca, func(m map[string]interface{}) { m["renewal"].(map[string]interface{})["use_ari"] = false })
	if _, err := RenewalWindow(ctx, r.dir, off, issued.ChainPEM); !errors.Is(err, ErrNoRenewalInfo) || ca.ARIRequests != before {
		t.Fatalf("use_ari false: %v", err)
	}
	// A grant for a CA this runner has under another address is not asked about.
	other := stepGrant(t, ca, func(m map[string]interface{}) {
		m["ca"].(map[string]interface{})["directory_url"] = "https://acme.invalid/directory"
	})
	if _, err := RenewalWindow(ctx, r.dir, other, issued.ChainPEM); !errors.Is(err, ErrNoRenewalInfo) || ca.ARIRequests != before {
		t.Fatalf("another address: %v", err)
	}
	// A CA without renewal information says so.
	ca.NoARI = true
	if _, err := RenewalWindow(ctx, r.dir, r.g, issued.ChainPEM); !errors.Is(err, ErrNoRenewalInfo) {
		t.Fatalf("no renewal information: %v", err)
	}
	ca.NoARI = false
	// A certificate the CA does not know is an error, not "no renewal information".
	otherCA := clmtest.NewFakeCA()
	defer otherCA.Close()
	r2 := newOrderRun(t, otherCA, nil)
	foreign, err := r2.order("", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := RenewalWindow(ctx, r.dir, r.g, foreign.ChainPEM); err == nil || errors.Is(err, ErrNoRenewalInfo) {
		t.Fatalf("a certificate from another CA: %v", err)
	}
	if _, err := RenewalWindow(ctx, r.dir, r.g, "not a certificate"); err == nil {
		t.Fatal("text that is not a certificate was accepted")
	}
}

func TestOrderSaysWhichCertificateItReplaces(t *testing.T) {
	ca := clmtest.NewFakeCA()
	defer ca.Close()
	r := newOrderRun(t, ca, nil)
	first, err := r.order("", "")
	if err != nil {
		t.Fatal(err)
	}
	id := clmtest.ARIID(first.Leaf)
	if len(ca.Replaced) != 0 {
		t.Fatal("a first order named a certificate it replaces")
	}
	if _, err := r.order(first.ChainPEM, ""); err != nil {
		t.Fatal(err)
	}
	if ca.Replaced[id] != 1 || ca.OrdersPlaced != 2 {
		t.Fatalf("replaced %d, orders %d", ca.Replaced[id], ca.OrdersPlaced)
	}
	// The CA says the certificate was already replaced. The renewal goes ahead without the link.
	if _, err := r.order(first.ChainPEM, ""); err != nil {
		t.Fatalf("an order the CA would not link was not placed: %v", err)
	}
	if ca.Replaced[id] != 1 || ca.OrdersPlaced != 3 || ca.Issued != 3 {
		t.Fatalf("replaced %d, orders %d, issued %d", ca.Replaced[id], ca.OrdersPlaced, ca.Issued)
	}
	// A certificate the CA does not know, and text that is no certificate: the same.
	for _, replaces := range []string{string(ca.TLSRootPEM()), "garbage"} {
		if _, err := r.order(replaces, ""); err != nil {
			t.Fatalf("replaces %.20q: %v", replaces, err)
		}
	}
	// A rate limit is not mistaken for a refusal of the link.
	ca.RateLimit = true
	if _, err := r.order(first.ChainPEM, ""); stepCode(err) != "ca_rate_limited" {
		t.Fatalf("%v", err)
	}
	ca.RateLimit = false

	// Nothing is said when the grant does not ask for renewal information, or the CA has none.
	t.Run("use_ari false", func(t *testing.T) {
		ca := clmtest.NewFakeCA()
		defer ca.Close()
		r := newOrderRun(t, ca, func(m map[string]interface{}) { m["renewal"].(map[string]interface{})["use_ari"] = false })
		first, err := r.order("", "")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := r.order(first.ChainPEM, ""); err != nil || len(ca.Replaced) != 0 {
			t.Fatalf("%v, replaced %v", err, ca.Replaced)
		}
	})
	t.Run("a CA without renewal information", func(t *testing.T) {
		ca := clmtest.NewFakeCA()
		defer ca.Close()
		ca.NoARI = true
		r := newOrderRun(t, ca, nil)
		first, err := r.order("", "")
		if err != nil {
			t.Fatal(err)
		}
		// This CA would refuse the field, so the order must not carry it.
		if _, err := r.order(first.ChainPEM, ""); err != nil || len(ca.Replaced) != 0 || ca.OrdersPlaced != 2 {
			t.Fatalf("%v, replaced %v, orders %d", err, ca.Replaced, ca.OrdersPlaced)
		}
	})
}

func TestInterruptedOrderIsPickedUp(t *testing.T) {
	t.Run("stopped before the names were proven", func(t *testing.T) {
		ca := clmtest.NewFakeCA()
		defer ca.Close()
		r := newOrderRun(t, ca, nil)
		if _, err := r.order("", "order placed"); err == nil {
			t.Fatal("the cut-off run reported success")
		}
		if r.notes() != 1 || ca.OrdersPlaced != 1 || ca.Issued != 0 {
			t.Fatalf("notes %d, orders %d, issued %d", r.notes(), ca.OrdersPlaced, ca.Issued)
		}
		if info, err := os.Stat(savedOrderPath(r.dir, stepJob("ORDER"))); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("the note: %v", err)
		}
		issued, err := r.order("", "")
		if err != nil {
			t.Fatal(err)
		}
		if ca.OrdersPlaced != 1 || ca.Issued != 1 || r.stages[0] != "order picked up" || r.notes() != 0 {
			t.Fatalf("orders %d, issued %d, stages %v, notes %d", ca.OrdersPlaced, ca.Issued, r.stages, r.notes())
		}
		if got := strings.Join(issued.Leaf.DNSNames, ","); got != "portal.example.com,*.apps.example.com" {
			t.Fatalf("names: %s", got)
		}
	})
	t.Run("stopped while the CA was issuing", func(t *testing.T) {
		ca := clmtest.NewFakeCA()
		defer ca.Close()
		ca.PendingPolls = 1 << 30
		r := newOrderRun(t, ca, nil)
		if _, err := r.order("", "waiting for the certificate"); err == nil {
			t.Fatal("the cut-off run reported success")
		}
		// The CA has issued; the runner never fetched the certificate.
		if ca.Issued != 1 || r.notes() != 1 {
			t.Fatalf("issued %d, notes %d", ca.Issued, r.notes())
		}
		ca.PendingPolls = 0
		txt := ca.TXTCreated
		if _, err := r.order("", ""); err != nil {
			t.Fatal(err)
		}
		// The same certificate is fetched: no second order, no second certificate, no new proof.
		if ca.OrdersPlaced != 1 || ca.Issued != 1 || ca.TXTCreated != txt || r.notes() != 0 {
			t.Fatalf("orders %d, issued %d, TXT %d (was %d), notes %d", ca.OrdersPlaced, ca.Issued, ca.TXTCreated, txt, r.notes())
		}
	})
	t.Run("stopped after one of two names was proven", func(t *testing.T) {
		ca := clmtest.NewFakeCA()
		defer ca.Close()
		r := newOrderRun(t, ca, nil)
		// The run is cut off when it looks for the second name's record: the first name
		// is proven and its record is gone by then.
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		_, err := Order(ctx, r.dir, stepJob("ORDER"), r.g, r.csrPEM, OrderOptions{PollInterval: 5 * time.Millisecond,
			Resolver: cuttingResolver{Resolver: ca.Resolver(), cut: func() bool { return ca.TXTDeleted == 1 }, cancel: cancel}})
		if err == nil || ca.TXTDeleted < 1 || ca.Issued != 0 {
			t.Fatalf("the run was not cut off after the first name: %v (TXT deleted %d, issued %d)", err, ca.TXTDeleted, ca.Issued)
		}
		created := ca.TXTCreated
		if _, err := r.order("", ""); err != nil {
			t.Fatal(err)
		}
		// Only the second name is proven again: one more record, not two.
		if ca.OrdersPlaced != 1 || ca.Issued != 1 || ca.TXTCreated != created+1 {
			t.Fatalf("orders %d, issued %d, TXT created %d (was %d)", ca.OrdersPlaced, ca.Issued, ca.TXTCreated, created)
		}
	})
	t.Run("the CA no longer has the order", func(t *testing.T) {
		ca := clmtest.NewFakeCA()
		defer ca.Close()
		r := newOrderRun(t, ca, nil)
		if _, err := r.order("", "order placed"); err == nil {
			t.Fatal("the cut-off run reported success")
		}
		ca.ForgetOrders()
		if _, err := r.order("", ""); err != nil {
			t.Fatal(err)
		}
		if ca.OrdersPlaced != 2 || ca.Issued != 1 || r.stages[0] != "order placed" || r.notes() != 0 {
			t.Fatalf("orders %d, issued %d, stages %v", ca.OrdersPlaced, ca.Issued, r.stages)
		}
	})
	t.Run("a note that is not for this request is ignored", func(t *testing.T) {
		for name, change := range map[string]func(*savedOrder, *clmtest.FakeCA){
			"another signing request": func(o *savedOrder, _ *clmtest.FakeCA) { o.CSRSHA256 = strings.Repeat("0", 64) },
			"another CA":              func(o *savedOrder, _ *clmtest.FakeCA) { o.DirectoryURL = "https://acme.invalid/directory" },
			"another account":         func(o *savedOrder, _ *clmtest.FakeCA) { o.Account = "someone-else" },
			"an address elsewhere":    func(o *savedOrder, _ *clmtest.FakeCA) { o.OrderURL = "https://elsewhere.invalid/order/1" },
			"an address not https": func(o *savedOrder, ca *clmtest.FakeCA) {
				o.OrderURL = strings.Replace(o.OrderURL, "https://", "http://", 1)
			},
		} {
			ca := clmtest.NewFakeCA()
			r := newOrderRun(t, ca, nil)
			if _, err := r.order("", "order placed"); err == nil {
				t.Fatal("the cut-off run reported success")
			}
			path := savedOrderPath(r.dir, stepJob("ORDER"))
			var o savedOrder
			data, _ := os.ReadFile(path)
			if err := json.Unmarshal(data, &o); err != nil || o.OrderURL == "" {
				t.Fatalf("the note cannot be read: %v", err)
			}
			change(&o, ca)
			out, _ := json.Marshal(o)
			_ = os.WriteFile(path, out, 0o600)
			if _, err := r.order("", ""); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if ca.OrdersPlaced != 2 || r.stages[0] != "order placed" {
				t.Errorf("%s: orders %d, stages %v", name, ca.OrdersPlaced, r.stages)
			}
			ca.Close()
		}
	})
	t.Run("an order for other names is not picked up", func(t *testing.T) {
		ca := clmtest.NewFakeCA()
		defer ca.Close()
		r := newOrderRun(t, ca, nil)
		if _, err := r.order("", "order placed"); err == nil {
			t.Fatal("the cut-off run reported success")
		}
		// The same account places an order for only one of the names; the note is pointed at it.
		other := newOrderRun(t, ca, func(m map[string]interface{}) { m["names"] = []interface{}{"portal.example.com"} })
		other.dir = r.dir
		if _, err := other.order("", "order placed"); err == nil {
			t.Fatal("the cut-off run reported success")
		}
		// other's note has replaced r's (same job ID in this test), with other's request digest.
		path := savedOrderPath(r.dir, stepJob("ORDER"))
		var o savedOrder
		data, _ := os.ReadFile(path)
		_ = json.Unmarshal(data, &o)
		csr, _ := CheckCSR(r.csrPEM, r.g)
		o.CSRSHA256 = csrDigest(csr)
		out, _ := json.Marshal(o)
		_ = os.WriteFile(path, out, 0o600)
		issued, err := r.order("", "")
		if err != nil {
			t.Fatal(err)
		}
		if ca.OrdersPlaced != 3 || r.stages[0] != "order placed" || strings.Join(issued.Leaf.DNSNames, ",") != "portal.example.com,*.apps.example.com" {
			t.Fatalf("orders %d, stages %v, names %v", ca.OrdersPlaced, r.stages, issued.Leaf.DNSNames)
		}
	})
	t.Run("old notes are cleared away", func(t *testing.T) {
		ca := clmtest.NewFakeCA()
		defer ca.Close()
		r := newOrderRun(t, ca, nil)
		dir := filepath.Join(r.dir, "acme", "orders")
		_ = os.MkdirAll(dir, 0o700)
		old, recent := filepath.Join(dir, "job_old.json"), filepath.Join(dir, "job_recent.json")
		_ = os.WriteFile(old, []byte("{}"), 0o600)
		_ = os.WriteFile(recent, []byte("{}"), 0o600)
		_ = os.Chtimes(old, time.Now().Add(-15*24*time.Hour), time.Now().Add(-15*24*time.Hour))
		if _, err := r.order("", ""); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(old); !errors.Is(err, os.ErrNotExist) {
			t.Error("a note of 15 days ago was kept")
		}
		if _, err := os.Stat(recent); err != nil {
			t.Error("a recent note of another job was removed")
		}
	})
}
