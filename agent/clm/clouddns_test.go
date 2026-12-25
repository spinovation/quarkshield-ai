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

func caClient(t *testing.T, ca *clmtest.FakeCA) *http.Client {
	t.Helper()
	conn := &ConnectorConfig{CABundleFile: filepath.Join(t.TempDir(), "ca.pem")}
	if err := os.WriteFile(conn.CABundleFile, ca.TLSRootPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	client, err := conn.HTTPClientFor()
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func azureFor(t *testing.T, ca *clmtest.FakeCA) *AzureDNS {
	client := caClient(t, ca)
	creds := &AzureCredentials{TenantID: ca.AzureTenant, ClientID: ca.AzureClientID, ClientSecret: ca.AzureSecret}
	return &AzureDNS{APIBase: ca.AzureAPIBase(), SubscriptionID: ca.AzureSub, ResourceGroup: ca.AzureRG, Zone: ca.AzureZone,
		Private: ca.AzurePrivate, HTTP: client, Tokens: AzureClientSecret(creds, "", ca.AzureAuthBase(), client)}
}

func googleFor(t *testing.T, ca *clmtest.FakeCA) *GoogleDNS {
	t.Helper()
	client := caClient(t, ca)
	file := filepath.Join(t.TempDir(), "sa.json")
	if err := os.WriteFile(file, ca.GoogleKeyJSON(), 0o600); err != nil {
		t.Fatal(err)
	}
	key, err := readGoogleKeyFile(file)
	if err != nil {
		t.Fatal(err)
	}
	return &GoogleDNS{APIBase: ca.GoogleAPIBase(), Project: ca.GoogleProject, Zone: ca.GoogleZone, HTTP: client,
		PollInterval: 5 * time.Millisecond, Tokens: GoogleServiceAccount(key, ca.GoogleAuthBase(), client)}
}

// Every provider that keeps all values of a name in one record set must add and remove
// only its own value.
func TestCloudDNSKeepsOtherValuesAtTheSameName(t *testing.T) {
	for _, provider := range []string{"azure", "azure-private", "google"} {
		t.Run(provider, func(t *testing.T) {
			ca := clmtest.NewFakeCA()
			defer ca.Close()
			var solver DNSSolver
			kind := "google"
			switch provider {
			case "google":
				ca.GooglePendingPolls = 2
				solver = googleFor(t, ca)
			default:
				kind = "azure"
				ca.AzurePrivate = provider == "azure-private"
				solver = azureFor(t, ca)
			}
			ctx := context.Background()
			const name = "_acme-challenge.portal.example.com"
			ca.SeedCloudTXT(kind, name, "someone-elses-value")
			if kind == "azure" {
				ca.AzureMetadata[name] = map[string]string{"owner": "another-team"}
			}
			for _, v := range []string{"first", "second", "second"} { // the repeat is a run cut short
				if err := solver.Present(ctx, name, v); err != nil {
					t.Fatal(err)
				}
			}
			if got := strings.Join(ca.TXT(name), ","); got != "first,second,someone-elses-value" {
				t.Fatalf("after presenting: %s", got)
			}
			if ca.CloudTTL(kind, name) != 300 {
				t.Fatalf("the shared record set's TTL was changed to %d", ca.CloudTTL(kind, name))
			}
			for _, v := range []string{"first", "second", "never-there"} {
				if err := solver.CleanUp(ctx, name, v); err != nil {
					t.Fatal(err)
				}
			}
			if got := strings.Join(ca.TXT(name), ","); got != "someone-elses-value" {
				t.Fatalf("after cleaning up: %s", got)
			}
			if kind == "azure" && ca.AzureMetadata[name]["owner"] != "another-team" {
				t.Fatal("the record set's metadata was lost")
			}
			// With nothing else at the name, the record set is created and then deleted.
			const fresh = "_acme-challenge.fresh.example.com"
			if err := solver.Present(ctx, fresh, "only"); err != nil {
				t.Fatal(err)
			}
			if ca.CloudTTL(kind, fresh) != 60 {
				t.Fatalf("new record set TTL: %d", ca.CloudTTL(kind, fresh))
			}
			if err := solver.CleanUp(ctx, fresh, "only"); err != nil {
				t.Fatal(err)
			}
			if len(ca.TXT(fresh)) != 0 || ca.CloudTTL(kind, fresh) != 0 {
				t.Fatal("the record set was not deleted")
			}
			if err := solver.CleanUp(ctx, fresh, "only"); err != nil { // nothing left: not an error
				t.Fatal(err)
			}
			if ca.TXTCreated != 3 || ca.TXTDeleted != 3 {
				t.Fatalf("values created %d, deleted %d", ca.TXTCreated, ca.TXTDeleted)
			}
			// One token served every request.
			if n := ca.AzureTokenRequests + ca.GoogleTokenRequests; n != 1 {
				t.Fatalf("asked for a token %d times", n)
			}
			if kind == "google" && ca.GoogleChangePolls == 0 {
				t.Fatal("did not wait for the change")
			}
		})
	}
}

func TestAzureDNSRefusals(t *testing.T) {
	ca := clmtest.NewFakeCA()
	defer ca.Close()
	ctx := context.Background()
	expect := func(az *AzureDNS, name, want string) {
		t.Helper()
		err := az.Present(ctx, name, "v")
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("want %q, got %v", want, err)
		}
		if strings.Contains(fmt.Sprint(err), ca.AzureSecret) {
			t.Fatal("the secret is in the error text")
		}
	}
	const name = "_acme-challenge.a.example.com"
	client := caClient(t, ca)

	az := azureFor(t, ca)
	az.Tokens = AzureClientSecret(&AzureCredentials{TenantID: ca.AzureTenant, ClientID: ca.AzureClientID, ClientSecret: "wrong-secret-000"}, "", ca.AzureAuthBase(), client)
	expect(az, name, "invalid_client: AADSTS7000215")

	az = azureFor(t, ca)
	az.Tokens = AzureClientSecret(&AzureCredentials{TenantID: "99999999-9999-4999-8999-999999999999", ClientID: ca.AzureClientID, ClientSecret: ca.AzureSecret}, "", ca.AzureAuthBase(), client)
	expect(az, name, "AADSTS90002")

	// A token for the government cloud is not asked from, or accepted by, the public one.
	az = azureFor(t, ca)
	az.Tokens = AzureClientSecret(&AzureCredentials{TenantID: ca.AzureTenant, ClientID: ca.AzureClientID, ClientSecret: ca.AzureSecret}, "usgovernment", ca.AzureAuthBase(), client)
	expect(az, name, "invalid_scope")

	expect(azureFor(t, ca), "_acme-challenge.portal.example.org", "is not in the DNS zone example.com")

	// A wrong resource group must not look like "no record yet".
	az = azureFor(t, ca)
	az.ResourceGroup = "other-rg"
	expect(az, name, "ResourceNotFound")

	// A public-zone request against a private zone, and the other way round.
	az = azureFor(t, ca)
	az.Private = true
	expect(az, name, "ResourceNotFound")

	ca.AzureDeny = true
	expect(azureFor(t, ca), name, "AuthorizationFailed")
	if ca.TXTCreated != 0 {
		t.Fatal("a refused request created a record")
	}
}

func TestGoogleDNSRefusals(t *testing.T) {
	ca := clmtest.NewFakeCA()
	defer ca.Close()
	ctx := context.Background()
	const name = "_acme-challenge.a.example.com"
	expect := func(g *GoogleDNS, want string) {
		t.Helper()
		err := g.Present(ctx, name, "v")
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("want %q, got %v", want, err)
		}
	}
	// A key the service does not know.
	other := clmtest.NewFakeCA()
	defer other.Close()
	g := googleFor(t, ca)
	client := caClient(t, ca)
	file := filepath.Join(t.TempDir(), "sa.json")
	_ = os.WriteFile(file, other.GoogleKeyJSON(), 0o600)
	key, _ := readGoogleKeyFile(file)
	g.Tokens = GoogleServiceAccount(key, ca.GoogleAuthBase(), client)
	expect(g, "invalid_grant: Invalid JWT Signature")

	g = googleFor(t, ca)
	g.Zone = "other-zone"
	expect(g, "NOT_FOUND")

	g = googleFor(t, ca)
	g.Project = "other-project"
	expect(g, "NOT_FOUND")

	// A change that never finishes is reported.
	ca.GooglePendingPolls = 1000
	g = googleFor(t, ca)
	g.SyncWait = 40 * time.Millisecond
	expect(g, "did not report it done")
	ca.GooglePendingPolls = 0

	ca.GoogleDeny = true
	expect(googleFor(t, ca), "PERMISSION_DENIED")
}

func TestGoogleKeyFile(t *testing.T) {
	ca := clmtest.NewFakeCA()
	defer ca.Close()
	dir := t.TempDir()
	file := filepath.Join(dir, "sa.json")
	good := ca.GoogleKeyJSON()
	_ = os.WriteFile(file, good, 0o600)
	key, err := readGoogleKeyFile(file)
	if err != nil || key.Email != ca.GoogleEmail || key.KeyID != "testkey1" {
		t.Fatalf("good key file: %v", err)
	}
	var m map[string]string
	_ = json.Unmarshal(good, &m)
	for name, change := range map[string]func(map[string]string){
		"user credentials": func(m map[string]string) { m["type"] = "authorized_user" },
		"no email":         func(m map[string]string) { m["client_email"] = "" },
		"no key":           func(m map[string]string) { m["private_key"] = "" },
		"key is not a key": func(m map[string]string) {
			m["private_key"] = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"
		},
	} {
		c := map[string]string{}
		for k, v := range m {
			c[k] = v
		}
		change(c)
		raw, _ := json.Marshal(c)
		_ = os.WriteFile(file, raw, 0o600)
		if _, err := readGoogleKeyFile(file); err == nil {
			t.Errorf("accepted: %s", name)
		} else if strings.Contains(err.Error(), "BEGIN") {
			t.Errorf("%s: the error quotes the key", name)
		}
	}
	_ = os.WriteFile(file, good, 0o600)
	_ = os.Chmod(file, 0o644)
	if _, err := readGoogleKeyFile(file); err == nil {
		t.Fatal("a key file other users can read was accepted")
	}
}

func TestAzureCredentialsFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), "azure.json")
	ok := `{"tenant_id":"11111111-1111-4111-8111-111111111111","client_id":"22222222-2222-4222-8222-222222222222","client_secret":"test~Only.Secret_0123456789"}`
	for _, text := range []string{`{}`, `not json`, strings.Replace(ok, "11111111-", "tenant-", 1), strings.Replace(ok, `"}`, `","extra":"x"}`, 1),
		strings.Replace(ok, "test~Only", "has a space", 1)} {
		_ = os.WriteFile(file, []byte(text), 0o600)
		if _, err := readAzureCredentialsFile(file); err == nil {
			t.Errorf("accepted: %s", text)
		} else if strings.Contains(err.Error(), "Secret_0123456789") {
			t.Errorf("the error quotes the secret: %v", err)
		}
	}
	_ = os.WriteFile(file, []byte(ok), 0o600)
	if _, err := readAzureCredentialsFile(file); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(file, 0o640)
	if _, err := readAzureCredentialsFile(file); err == nil {
		t.Fatal("a credentials file the group can read was accepted")
	}
}

func TestMachineIdentityTokens(t *testing.T) {
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.URL.String())
		switch {
		case r.URL.Path == "/metadata/identity/oauth2/token" && r.Header.Get("Metadata") == "true":
			// Azure sends expires_in as a number in quotes.
			fmt.Fprint(w, `{"access_token":"azure-vm-token","expires_in":"3599","resource":"`+r.URL.Query().Get("resource")+`","token_type":"Bearer"}`)
		case r.URL.Path == "/computeMetadata/v1/instance/service-accounts/default/token" && r.Header.Get("Metadata-Flavor") == "Google":
			fmt.Fprint(w, `{"access_token":"google-vm-token","expires_in":3599,"token_type":"Bearer"}`)
		default:
			w.WriteHeader(400)
			fmt.Fprint(w, `{"error":"invalid_request","error_description":"Identity not found"}`)
		}
	}))
	defer srv.Close()
	ctx := context.Background()

	az := AzureManagedIdentity("usgovernment", "44444444-4444-4444-8444-444444444444", srv.URL)
	for i := 0; i < 2; i++ {
		if tok, err := az.Token(ctx); err != nil || tok != "azure-vm-token" {
			t.Fatalf("azure: %q %v", tok, err)
		}
	}
	if len(seen) != 1 || !strings.Contains(seen[0], "resource=https%3A%2F%2Fmanagement.usgovcloudapi.net%2F") ||
		!strings.Contains(seen[0], "client_id=44444444-4444-4444-8444-444444444444") {
		t.Fatalf("azure metadata requests: %v", seen)
	}
	g := GoogleInstanceServiceAccount(srv.URL)
	if tok, err := g.Token(ctx); err != nil || tok != "google-vm-token" {
		t.Fatalf("google: %q %v", tok, err)
	}
	// A machine without an identity says so.
	none := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(400)
		fmt.Fprint(w, `{"error":"invalid_request","error_description":"Identity not found"}`)
	}))
	defer none.Close()
	if _, err := AzureManagedIdentity("", "", none.URL).Token(ctx); err == nil || !strings.Contains(err.Error(), "Identity not found") {
		t.Fatalf("got %v", err)
	}
}

func TestOrderThroughAzureAndGoogle(t *testing.T) {
	for _, provider := range []string{"azure", "google"} {
		t.Run(provider, func(t *testing.T) {
			ca := clmtest.NewFakeCA()
			defer ca.Close()
			g := stepGrant(t, ca, nil)
			csrPEM, err := GenerateKeyAndCSR(t.TempDir(), stepJob("GENERATE_KEY_AND_CSR"), g)
			if err != nil {
				t.Fatal(err)
			}
			ca.SeedCloudTXT(provider, "_acme-challenge.portal.example.com", "someone-elses-value")
			var credFile string
			dir := runnerDir(t, ca, func(c *ConnectorConfig) {
				credFile = filepath.Join(filepath.Dir(c.CABundleFile), "dns-credentials.json")
				if provider == "azure" {
					c.DNS = DNSConfig{Provider: "azure", Zone: ca.AzureZone, SubscriptionID: ca.AzureSub, ResourceGroup: ca.AzureRG,
						CredentialsFile: credFile, APIBase: ca.AzureAPIBase(), AuthBase: ca.AzureAuthBase()}
				} else {
					c.DNS = DNSConfig{Provider: "google", Zone: ca.GoogleZone, Project: ca.GoogleProject,
						CredentialsFile: credFile, APIBase: ca.GoogleAPIBase(), AuthBase: ca.GoogleAuthBase()}
				}
			})
			raw := ca.GoogleKeyJSON()
			if provider == "azure" {
				raw, _ = json.Marshal(AzureCredentials{TenantID: ca.AzureTenant, ClientID: ca.AzureClientID, ClientSecret: ca.AzureSecret})
			}
			if err := os.WriteFile(credFile, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadRunnerConfig(filepath.Join(dir, "runner.json")); err != nil {
				t.Fatalf("the configuration was refused: %v", err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			opt := OrderOptions{Resolver: ca.Resolver(), PollInterval: 5 * time.Millisecond}
			issued, err := Order(ctx, dir, stepJob("ORDER"), g, csrPEM, opt)
			if err != nil {
				t.Fatal(err)
			}
			if len(issued.Leaf.DNSNames) != 2 || ca.Issued != 1 || ca.TXTCreated != 2 || ca.TXTDeleted != 2 {
				t.Fatalf("names %v, values created %d, deleted %d", issued.Leaf.DNSNames, ca.TXTCreated, ca.TXTDeleted)
			}
			if got := strings.Join(ca.TXT("_acme-challenge.portal.example.com"), ","); got != "someone-elses-value" {
				t.Fatalf("the other value at the name: %q", got)
			}
			// A credentials file other users can read stops the order before the CA is asked.
			_ = os.Chmod(credFile, 0o644)
			before := ca.OrdersPlaced
			if _, err = Order(ctx, dir, stepJob("ORDER"), g, csrPEM, opt); stepCode(err) != "dns_credential" || ca.OrdersPlaced != before {
				t.Fatalf("got %v", err)
			}
		})
	}
}

func TestCloudDNSConfigIsStrict(t *testing.T) {
	path := filepath.Join(t.TempDir(), "runner.json")
	conn := func(dns string) string {
		return `{"connectors":{"le":{"directory_url":"https://acme.example/dir","terms_agreed":true,"dns":` + dns + `}}}`
	}
	const sub, cid = `"subscription_id":"33333333-3333-4333-8333-333333333333"`, `"identity_client_id":"44444444-4444-4444-8444-444444444444"`
	az := `{"provider":"azure","zone":"example.com",` + sub + `,"resource_group":"dns-rg"`
	gc := `{"provider":"google","zone":"example-zone","project":"my-project-1"`
	good := []string{
		az + `,"credentials_file":"/etc/az.json"}`,
		az + `,"managed_identity":true}`,
		az + `,"managed_identity":true,` + cid + `,"cloud":"usgovernment","private_zone":true}`,
		gc + `,"credentials_file":"/etc/sa.json"}`,
		gc + `,"instance_service_account":true}`,
	}
	bad := []string{
		az + `}`,
		az + `,"credentials_file":"/etc/az.json","managed_identity":true}`,
		az + `,"credentials_file":"/etc/az.json",` + cid + `}`,
		az + `,"managed_identity":true,"cloud":"china"}`,
		az + `,"managed_identity":true,"zone_id":"Z0123456789"}`,
		az + `,"managed_identity":true,"project":"my-project-1"}`,
		az + `,"managed_identity":true,"auth_base":"http://localhost"}`,
		strings.Replace(az, `"example.com"`, `"Example.com."`, 1) + `,"managed_identity":true}`,
		strings.Replace(az, `"dns-rg"`, `"dns/rg"`, 1) + `,"managed_identity":true}`,
		strings.Replace(az, `33333333-`, `sub-`, 1) + `,"managed_identity":true}`,
		gc + `}`,
		gc + `,"credentials_file":"/etc/sa.json","instance_service_account":true}`,
		gc + `,"instance_service_account":true,"region":"us-east-1"}`,
		gc + `,"instance_service_account":true,"private_zone":true}`,
		strings.Replace(gc, `"example-zone"`, `"example.com"`, 1) + `,"instance_service_account":true}`,
		strings.Replace(gc, `"my-project-1"`, `"My Project"`, 1) + `,"instance_service_account":true}`,
		`{"provider":"cloudflare","zone_id":"` + strings.Repeat("0a", 16) + `","token_file":"/etc/t","zone":"example.com"}`,
		`{"provider":"route53","zone_id":"Z0123456789ABCDEFGHIJ","instance_role":true,"managed_identity":true}`,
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
}
