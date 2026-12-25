package clm

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"quarkshield-scanner/clm/clmtest"
)

// The worked example in the AWS Signature Version 4 documentation.
func TestSignAWSv4MatchesThePublishedExample(t *testing.T) {
	req, _ := http.NewRequest(http.MethodGet, "https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08", nil)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	creds := &AWSCredentials{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"}
	signAWSv4(req, nil, creds, "us-east-1", "iam", time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC))
	want := "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, " +
		"SignedHeaders=content-type;host;x-amz-date, Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
	if got := req.Header.Get("Authorization"); got != want {
		t.Fatalf("signature differs from the published example:\n got %s\nwant %s", got, want)
	}
}

func r53For(t *testing.T, ca *clmtest.FakeCA) *Route53 {
	t.Helper()
	conn := &ConnectorConfig{CABundleFile: filepath.Join(t.TempDir(), "ca.pem")}
	if err := os.WriteFile(conn.CABundleFile, ca.TLSRootPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	client, err := conn.HTTPClientFor()
	if err != nil {
		t.Fatal(err)
	}
	return &Route53{APIBase: ca.R53APIBase(), ZoneID: ca.R53ZoneID, HTTP: client, PollInterval: 5 * time.Millisecond,
		Credentials: staticAWSCredentials{&AWSCredentials{AccessKeyID: ca.AWSKeyID, SecretAccessKey: ca.AWSSecret}}}
}

func TestRoute53KeepsOtherValuesAtTheSameName(t *testing.T) {
	ca := clmtest.NewFakeCA()
	defer ca.Close()
	r := r53For(t, ca)
	ctx := context.Background()
	const name = "_acme-challenge.portal.example.com"
	ca.SeedTXT(name, "someone-elses-value")
	// A record at a later name must not be mistaken for this one.
	ca.SeedTXT("_acme-challenge.zzz.example.com", "later-name")

	if err := r.Present(ctx, name, "first"); err != nil {
		t.Fatal(err)
	}
	if err := r.Present(ctx, name, "second"); err != nil {
		t.Fatal(err)
	}
	if err := r.Present(ctx, name, "second"); err != nil { // again, as after a run cut short
		t.Fatal(err)
	}
	if got := strings.Join(ca.TXT(name), ","); got != "first,second,someone-elses-value" {
		t.Fatalf("after presenting: %s", got)
	}
	if ca.TTL(name) != 300 {
		t.Fatalf("the shared record set's TTL was changed to %d", ca.TTL(name))
	}
	if err := r.CleanUp(ctx, name, "first"); err != nil {
		t.Fatal(err)
	}
	if err := r.CleanUp(ctx, name, "second"); err != nil {
		t.Fatal(err)
	}
	if err := r.CleanUp(ctx, name, "never-there"); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(ca.TXT(name), ","); got != "someone-elses-value" {
		t.Fatalf("after cleaning up: %s", got)
	}
	if got := strings.Join(ca.TXT("_acme-challenge.zzz.example.com"), ","); got != "later-name" {
		t.Fatalf("another name was touched: %s", got)
	}

	// With nothing else at the name, the record set is created and then deleted.
	const fresh = "_acme-challenge.fresh.example.com"
	if err := r.Present(ctx, fresh, "only"); err != nil {
		t.Fatal(err)
	}
	if ca.TTL(fresh) != 60 {
		t.Fatalf("new record set TTL: %d", ca.TTL(fresh))
	}
	if err := r.CleanUp(ctx, fresh, "only"); err != nil {
		t.Fatal(err)
	}
	if len(ca.TXT(fresh)) != 0 || ca.TTL(fresh) != 0 {
		t.Fatal("the record set was not deleted")
	}
	if err := r.CleanUp(ctx, fresh, "only"); err != nil { // nothing left: not an error
		t.Fatal(err)
	}
}

func TestRoute53WaitsForTheChange(t *testing.T) {
	ca := clmtest.NewFakeCA()
	defer ca.Close()
	ca.R53PendingPolls = 3
	r := r53For(t, ca)
	if err := r.Present(context.Background(), "_acme-challenge.a.example.com", "v"); err != nil {
		t.Fatal(err)
	}
	if ca.R53ChangePolls != 3 {
		t.Fatalf("asked about the change %d times, want 3", ca.R53ChangePolls)
	}
	// A change that never finishes is reported, not waited for without end.
	ca.R53PendingPolls = 1000
	r.SyncWait = 40 * time.Millisecond
	err := r.Present(context.Background(), "_acme-challenge.b.example.com", "v")
	if err == nil || !strings.Contains(err.Error(), "did not report it applied") {
		t.Fatalf("got %v", err)
	}
}

func TestRoute53Refusals(t *testing.T) {
	ca := clmtest.NewFakeCA()
	defer ca.Close()
	ctx := context.Background()
	expect := func(r *Route53, want string) {
		t.Helper()
		err := r.Present(ctx, "_acme-challenge.a.example.com", "v")
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("want %q, got %v", want, err)
		}
		if strings.Contains(fmt.Sprint(err), ca.AWSSecret) {
			t.Fatal("the secret is in the error text")
		}
	}
	r := r53For(t, ca)
	r.Credentials = staticAWSCredentials{&AWSCredentials{AccessKeyID: ca.AWSKeyID, SecretAccessKey: "a-different-secret-0123456789"}}
	expect(r, "SignatureDoesNotMatch")

	r = r53For(t, ca)
	r.Credentials = staticAWSCredentials{&AWSCredentials{AccessKeyID: "AKIAOTHERKEY00000000", SecretAccessKey: ca.AWSSecret}}
	expect(r, "InvalidClientTokenId")

	r = r53For(t, ca)
	r.Region = "us-gov-west-1" // signed for another partition than the server's
	expect(r, "SignatureDoesNotMatch")

	r = r53For(t, ca)
	r.ZoneID = "ZOTHERZONE"
	expect(r, "NoSuchHostedZone")

	ca.R53Deny = true
	expect(r53For(t, ca), "AccessDenied")
	if ca.TXTCreated != 0 {
		t.Fatal("a refused request created a record")
	}
}

func TestRoute53SessionTokenIsSentAndSigned(t *testing.T) {
	ca := clmtest.NewFakeCA()
	defer ca.Close()
	ca.AWSSessionToken = "tempToken/abc+123=="
	r := r53For(t, ca)
	if err := r.Present(context.Background(), "_acme-challenge.a.example.com", "v"); err == nil {
		t.Fatal("a request without the session token was accepted")
	}
	r.Credentials = staticAWSCredentials{&AWSCredentials{AccessKeyID: ca.AWSKeyID, SecretAccessKey: ca.AWSSecret, SessionToken: ca.AWSSessionToken}}
	if err := r.Present(context.Background(), "_acme-challenge.a.example.com", "v"); err != nil {
		t.Fatal(err)
	}
}

func TestInstanceRoleCredentials(t *testing.T) {
	calls := map[string]int{}
	expires := time.Now().Add(time.Hour)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls[r.Method+" "+r.URL.Path]++
		switch {
		case r.Method == http.MethodPut && r.URL.Path == "/latest/api/token":
			if r.Header.Get("X-aws-ec2-metadata-token-ttl-seconds") == "" {
				w.WriteHeader(400)
				return
			}
			fmt.Fprint(w, "imds-session")
		case r.Header.Get("X-aws-ec2-metadata-token") != "imds-session":
			w.WriteHeader(401)
		case r.URL.Path == "/latest/meta-data/iam/security-credentials/":
			fmt.Fprint(w, "clm-runner-role\n")
		case r.URL.Path == "/latest/meta-data/iam/security-credentials/clm-runner-role":
			_ = json.NewEncoder(w).Encode(map[string]any{"Code": "Success", "AccessKeyId": "ASIATESTONLY00000000",
				"SecretAccessKey": "tempSecret/0123456789abcdef", "Token": "tempToken+abc/123==", "Expiration": expires})
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	src := &InstanceRoleCredentials{Address: srv.URL}
	c, err := src.Credentials(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if c.AccessKeyID != "ASIATESTONLY00000000" || c.SessionToken != "tempToken+abc/123==" {
		t.Fatalf("credentials: %+v", c.AccessKeyID)
	}
	if _, err := src.Credentials(context.Background()); err != nil {
		t.Fatal(err)
	}
	if calls["PUT /latest/api/token"] != 1 {
		t.Fatalf("credentials still valid for an hour were fetched again: %v", calls)
	}
	// Close to expiry they are fetched again.
	src.expires = time.Now().Add(time.Minute)
	if _, err := src.Credentials(context.Background()); err != nil || calls["PUT /latest/api/token"] != 2 {
		t.Fatalf("credentials near expiry were not refreshed: %v %v", err, calls)
	}
	// No role attached.
	none := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			fmt.Fprint(w, "s")
			return
		}
		w.WriteHeader(404)
	}))
	defer none.Close()
	if _, err := (&InstanceRoleCredentials{Address: none.URL}).Credentials(context.Background()); err == nil || !strings.Contains(err.Error(), "no role") {
		t.Fatalf("got %v", err)
	}
}

func TestOrderThroughRoute53(t *testing.T) {
	ca := clmtest.NewFakeCA()
	defer ca.Close()
	ca.R53PendingPolls = 1
	g := stepGrant(t, ca, nil)
	csrPEM, err := GenerateKeyAndCSR(t.TempDir(), stepJob("GENERATE_KEY_AND_CSR"), g)
	if err != nil {
		t.Fatal(err)
	}
	ca.SeedTXT("_acme-challenge.portal.example.com", "someone-elses-value")
	var credFile string
	dir := runnerDir(t, ca, func(c *ConnectorConfig) {
		credFile = filepath.Join(filepath.Dir(c.CABundleFile), "aws.json")
		c.DNS = DNSConfig{Provider: "route53", ZoneID: ca.R53ZoneID, CredentialsFile: credFile, APIBase: ca.R53APIBase()}
	})
	raw, _ := json.Marshal(AWSCredentials{AccessKeyID: ca.AWSKeyID, SecretAccessKey: ca.AWSSecret})
	if err := os.WriteFile(credFile, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadRunnerConfig(filepath.Join(dir, "runner.json")); err != nil {
		t.Fatalf("the Route 53 configuration was refused: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	issued, err := Order(ctx, dir, stepJob("ORDER"), g, csrPEM, OrderOptions{Resolver: ca.Resolver(), PollInterval: 5 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if len(issued.Leaf.DNSNames) != 2 || ca.Issued != 1 {
		t.Fatalf("names: %v", issued.Leaf.DNSNames)
	}
	if ca.TXTCreated != 2 || ca.TXTDeleted != 2 {
		t.Fatalf("TXT values: created %d, deleted %d", ca.TXTCreated, ca.TXTDeleted)
	}
	if got := strings.Join(ca.TXT("_acme-challenge.portal.example.com"), ","); got != "someone-elses-value" {
		t.Fatalf("the other value at the name: %q", got)
	}

	// A credentials file other users can read stops the order before the CA is asked.
	if err := os.Chmod(credFile, 0o644); err != nil {
		t.Fatal(err)
	}
	before := ca.OrdersPlaced
	_, err = Order(ctx, dir, stepJob("ORDER"), g, csrPEM, OrderOptions{Resolver: ca.Resolver(), PollInterval: 5 * time.Millisecond})
	if stepCode(err) != "dns_credential" || ca.OrdersPlaced != before {
		t.Fatalf("got %v", err)
	}
}

func TestRoute53ConfigIsStrict(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "runner.json")
	conn := func(dns string) string {
		return `{"connectors":{"le":{"directory_url":"https://acme.example/dir","terms_agreed":true,"dns":` + dns + `}}}`
	}
	good := []string{
		`{"provider":"route53","zone_id":"Z0123456789ABCDEFGHIJ","credentials_file":"/etc/aws.json"}`,
		`{"provider":"route53","zone_id":"Z0123456789ABCDEFGHIJ","instance_role":true}`,
		`{"provider":"route53","zone_id":"Z0123456789ABCDEFGHIJ","instance_role":true,"region":"us-gov-west-1"}`,
	}
	bad := []string{
		`{"provider":"route53","zone_id":"Z0123456789ABCDEFGHIJ"}`,
		`{"provider":"route53","zone_id":"Z0123456789ABCDEFGHIJ","credentials_file":"/etc/aws.json","instance_role":true}`,
		`{"provider":"route53","zone_id":"` + strings.Repeat("0a", 16) + `","instance_role":true}`,
		`{"provider":"route53","zone_id":"/hostedzone/Z0123456789","instance_role":true}`,
		`{"provider":"route53","zone_id":"Z0123456789ABCDEFGHIJ","token_file":"/etc/t","instance_role":true}`,
		`{"provider":"route53","zone_id":"Z0123456789ABCDEFGHIJ","instance_role":true,"region":"eu-west-1"}`,
		`{"provider":"route53","zone_id":"Z0123456789ABCDEFGHIJ","instance_role":true,"api_base":"http://localhost:4566"}`,
		`{"provider":"cloudflare","zone_id":"` + strings.Repeat("0a", 16) + `","token_file":"/etc/t","instance_role":true}`,
		`{"provider":"cloudflare","zone_id":"` + strings.Repeat("0a", 16) + `","token_file":"/etc/t","region":"us-east-1"}`,
		`{"provider":"godaddy","zone_id":"Z0123456789ABCDEFGHIJ","instance_role":true}`,
	}
	for _, dns := range good {
		_ = os.WriteFile(path, []byte(conn(dns)), 0o600)
		if _, err := LoadRunnerConfig(path); err != nil {
			t.Errorf("refused: %s: %v", dns, err)
		}
	}
	for _, dns := range bad {
		_ = os.WriteFile(path, []byte(conn(dns)), 0o600)
		if _, err := LoadRunnerConfig(path); err == nil {
			t.Errorf("accepted: %s", dns)
		}
	}

	// The credentials file.
	file := filepath.Join(dir, "aws.json")
	ok := `{"access_key_id":"AKIATESTONLY00000000","secret_access_key":"testOnlySecret/notARealKey+0123456789abc"}`
	for _, text := range []string{`{}`, `not json`, strings.Replace(ok, "AKIA", "akia", 1),
		strings.Replace(ok, `"}`, `","extra":"x"}`, 1), strings.Replace(ok, "testOnlySecret", "has a space", 1)} {
		_ = os.WriteFile(file, []byte(text), 0o600)
		_, err := readAWSCredentialsFile(file)
		if err == nil {
			t.Errorf("accepted credentials: %s", text)
		} else if strings.Contains(err.Error(), "notARealKey") {
			t.Errorf("the error quotes the secret: %v", err)
		}
	}
	_ = os.WriteFile(file, []byte(ok), 0o600)
	if _, err := readAWSCredentialsFile(file); err != nil {
		t.Fatal(err)
	}
}

func TestRoute53Name(t *testing.T) {
	for in, want := range map[string]string{
		`_acme-challenge.Example.COM.`: "_acme-challenge.example.com",
		`\052.example.com.`:            "*.example.com",
		`a\100b.example.com`:           "a@b.example.com",
	} {
		if got := route53Name(in); got != want {
			t.Errorf("%s: got %s, want %s", in, got, want)
		}
	}
}
