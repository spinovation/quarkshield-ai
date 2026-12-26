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

// privateSetup writes a runner configuration for one pretend private CA and returns the
// directory, the grant that names it, and a signing request.
func privateSetup(t *testing.T, ca *clmtest.FakeCA, kind string, change func(*ConnectorConfig, func(name, text string, mode os.FileMode) string)) (string, *Grant, string) {
	t.Helper()
	dir := t.TempDir()
	write := func(name, text string, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(text), mode); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(p, mode)
		return p
	}
	conn := &ConnectorConfig{Type: kind, CABundleFile: write("ca.pem", string(ca.TLSRootPEM()), 0o600)}
	switch kind {
	case "vault":
		conn.DirectoryURL = ca.VaultSignURL()
		conn.Vault = &VaultConfig{TokenFile: write("vault.token", ca.Private.VaultToken+"\n", 0o600), TTL: "720h"}
	case "aws-private-ca":
		conn.DirectoryURL, _ = AWSPrivateCAAddress(ca.Private.PCAArn)
		raw, _ := json.Marshal(AWSCredentials{AccessKeyID: ca.AWSKeyID, SecretAccessKey: ca.AWSSecret})
		conn.AWSPrivateCA = &AWSPrivateCAConfig{CAArn: ca.Private.PCAArn, CredentialsFile: write("aws.json", string(raw), 0o600),
			SigningAlgorithm: "SHA256WITHECDSA", ValidityDays: 90, APIBase: ca.PCAAPIBase()}
	case "adcs":
		conn.DirectoryURL = ca.ADCSURL()
		raw, _ := json.Marshal(map[string]string{"username": ca.Private.ADCSUser, "password": ca.Private.ADCSPassword})
		conn.ADCS = &ADCSConfig{Template: ca.Private.ADCSTemplate, CredentialsFile: write("adcs.json", string(raw), 0o600)}
	}
	if change != nil {
		change(conn, write)
	}
	out, _ := json.Marshal(RunnerConfig{Connectors: map[string]*ConnectorConfig{"pretend-ca": conn}})
	write("runner.json", string(out), 0o600)
	g := stepGrant(t, ca, func(m map[string]interface{}) {
		m["ca"] = map[string]interface{}{"connector": "pretend-ca", "directory_url": conn.DirectoryURL, "backup_connector": nil}
	})
	csrPEM, err := GenerateKeyAndCSR(t.TempDir(), stepJob("GENERATE_KEY_AND_CSR"), g)
	if err != nil {
		t.Fatal(err)
	}
	return dir, g, csrPEM
}

func TestOrderFromPrivateCAs(t *testing.T) {
	for _, kind := range []string{"vault", "vault-approle", "aws-private-ca", "adcs"} {
		t.Run(kind, func(t *testing.T) {
			ca := clmtest.NewFakeCA()
			defer ca.Close()
			ca.Private.PCAPendingPolls = 2
			var change func(*ConnectorConfig, func(string, string, os.FileMode) string)
			connType := kind
			if kind == "vault-approle" {
				connType = "vault"
				ca.Private.VaultNamespace = "teams/web"
				change = func(c *ConnectorConfig, write func(string, string, os.FileMode) string) {
					c.Vault = &VaultConfig{RoleID: ca.Private.VaultRoleID, SecretIDFile: write("secret-id", ca.Private.VaultSecretID+"\n", 0o600), Namespace: "teams/web"}
				}
			}
			dir, g, csrPEM := privateSetup(t, ca, connType, change)
			if _, err := LoadRunnerConfig(filepath.Join(dir, "runner.json")); err != nil {
				t.Fatalf("the configuration was refused: %v", err)
			}
			var stages []string
			opt := OrderOptions{PollInterval: 5 * time.Millisecond, Progress: func(s string) { stages = append(stages, s) }}
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			issued, err := Order(ctx, dir, stepJob("ORDER"), g, csrPEM, opt)
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.Join(issued.Leaf.DNSNames, ","); got != "portal.example.com,*.apps.example.com" {
				t.Fatalf("names: %s", got)
			}
			// Leaf and issuing CA, in that order. The root the CA also returned is left out.
			if strings.Count(issued.ChainPEM, "BEGIN CERTIFICATE") != 2 || !strings.Contains(issued.Leaf.Issuer.CommonName, "Issuing CA") {
				t.Fatalf("the chain is not leaf plus issuing CA:\n%s", issued.ChainPEM)
			}
			if len(stages) != 1 || stages[0] != "order placed" {
				t.Fatalf("progress: %v", stages)
			}
			// No DNS record, no ACME account and no ACME order were made.
			if ca.TXTCreated != 0 || ca.OrdersPlaced != 0 || ca.Accounts != 0 || ca.Issued != 1 {
				t.Fatalf("TXT %d, orders %d, accounts %d, issued %d", ca.TXTCreated, ca.OrdersPlaced, ca.Accounts, ca.Issued)
			}
			if _, err := os.Stat(filepath.Join(dir, "acme")); err == nil {
				t.Fatal("an ACME account key was created for a private CA")
			}
			switch kind {
			case "vault":
				s := ca.Private.VaultLastSign
				if s["alt_names"] != "portal.example.com,*.apps.example.com" || s["common_name"] != "portal.example.com" || s["ttl"] != "720h" || ca.Private.VaultLogins != 0 {
					t.Fatalf("what Vault was asked: %v", s)
				}
			case "vault-approle":
				if ca.Private.VaultLogins != 1 || ca.Private.VaultLastSign["ttl"] != nil {
					t.Fatalf("logins %d, asked %v", ca.Private.VaultLogins, ca.Private.VaultLastSign)
				}
			case "aws-private-ca":
				in := ca.Private.PCALastIssue
				if in["TemplateArn"] != "arn:aws:acm-pca:::template/EndEntityServerAuthCertificate/V1" || in["Validity"].(map[string]any)["Value"] != float64(90) {
					t.Fatalf("what AWS Private CA was asked: %v", in)
				}
				// The same job and request again get the same certificate, not a second one.
				again, err := Order(ctx, dir, stepJob("ORDER"), g, csrPEM, opt)
				if err != nil || again.FingerprintSHA256 != issued.FingerprintSHA256 || ca.Issued != 1 || ca.Private.PCAIssueCalls != 2 {
					t.Fatalf("the repeat: %v, issued %d", err, ca.Issued)
				}
			}
		})
	}
}

func TestPrivateCARefusals(t *testing.T) {
	type write = func(string, string, os.FileMode) string
	cases := []struct {
		name  string
		kind  string
		ca    func(*clmtest.FakeCA)
		conn  func(*ConnectorConfig, write)
		code  string
		retry bool
		text  string
	}{
		{"vault: a token Vault does not know", "vault", nil, func(c *ConnectorConfig, w write) { c.Vault.TokenFile = w("t2", "hvs.someOtherToken\n", 0o600) }, "ca_denied", false, "permission denied"},
		{"vault: sealed", "vault", func(ca *clmtest.FakeCA) { ca.Private.VaultSealed = true }, nil, "ca_unavailable", true, "sealed"},
		{"vault: token file others can read", "vault", nil, func(c *ConnectorConfig, w write) { c.Vault.TokenFile = w("t3", "hvs.x\n", 0o644) }, "ca_credential", false, "0600"},
		{"vault: wrong AppRole secret", "vault", nil, func(c *ConnectorConfig, w write) {
			c.Vault = &VaultConfig{RoleID: "role-0123", SecretIDFile: w("sid", "wrong\n", 0o600)}
		}, "ca_credential", false, "AppRole login failed"},
		{"vault: the namespace is missing", "vault", func(ca *clmtest.FakeCA) { ca.Private.VaultNamespace = "teams/web" }, nil, "ca_refused", false, "no handler"},
		{"vault: the CA adds a name", "vault", func(ca *clmtest.FakeCA) { ca.ExtraName = "extra.example.org" }, nil, "certificate_not_as_granted", false, "extra.example.org"},
		{"vault: the CA issues for another key", "vault", func(ca *clmtest.FakeCA) { ca.WrongKey = true }, nil, "certificate_not_as_granted", false, "no certificate for the key"},
		{"aws: not authorized", "aws-private-ca", func(ca *clmtest.FakeCA) { ca.Private.PCADeny = true }, nil, "ca_denied", false, "AccessDeniedException"},
		{"aws: wrong secret key", "aws-private-ca", nil, func(c *ConnectorConfig, w write) {
			c.AWSPrivateCA.CredentialsFile = w("aws2.json", `{"access_key_id":"AKIATESTONLY00000000","secret_access_key":"anotherSecret/notARealKey+0123456789abc"}`, 0o600)
		}, "ca_denied", false, "SignatureDoesNotMatch"},
		{"aws: an algorithm the CA's key does not fit", "aws-private-ca", nil, func(c *ConnectorConfig, w write) { c.AWSPrivateCA.SigningAlgorithm = "SHA256WITHRSA" }, "ca_refused", false, "InvalidArgsException"},
		{"aws: the CA adds a name", "aws-private-ca", func(ca *clmtest.FakeCA) { ca.ExtraName = "extra.example.org" }, nil, "certificate_not_as_granted", false, "extra.example.org"},
		{"adcs: wrong password", "adcs", nil, func(c *ConnectorConfig, w write) {
			c.ADCS.CredentialsFile = w("a2.json", `{"username":"CORP\\svc-clm","password":"wrong"}`, 0o600)
		}, "ca_credential", false, "Basic authentication"},
		{"adcs: held for a CA manager", "adcs", func(ca *clmtest.FakeCA) { ca.Private.ADCSPending = true }, nil, "ca_pending_approval", false, "approve"},
		{"adcs: denied", "adcs", func(ca *clmtest.FakeCA) { ca.Private.ADCSDeny = true }, nil, "ca_denied", false, "denied"},
		{"adcs: a template the CA does not offer", "adcs", nil, func(c *ConnectorConfig, w write) { c.ADCS.Template = "NoSuchTemplate" }, "ca_denied", false, "NoSuchTemplate"},
		{"adcs: credentials file that is not JSON", "adcs", nil, func(c *ConnectorConfig, w write) {
			c.ADCS.CredentialsFile = w("a3.json", "svc-clm:secret-value\n", 0o600)
		}, "ca_credential", false, "not a credentials file"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ca := clmtest.NewFakeCA()
			defer ca.Close()
			if c.ca != nil {
				c.ca(ca)
			}
			dir, g, csrPEM := privateSetup(t, ca, c.kind, c.conn)
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			issued, err := Order(ctx, dir, stepJob("ORDER"), g, csrPEM, OrderOptions{PollInterval: 5 * time.Millisecond})
			if issued != nil || err == nil {
				t.Fatal("a certificate was passed on")
			}
			se, _ := err.(*StepError)
			if se == nil || se.Code != c.code || se.Retry != c.retry || !strings.Contains(se.Message, c.text) {
				t.Fatalf("got %#v, want code %s retry %v with %q", err, c.code, c.retry, c.text)
			}
			for _, secret := range []string{ca.Private.VaultToken, ca.Private.VaultSecretID, ca.Private.ADCSPassword, ca.AWSSecret, "secret-value", "hvs.someOtherToken"} {
				if strings.Contains(err.Error(), secret) {
					t.Fatalf("the error holds a credential: %v", err)
				}
			}
		})
	}
	// The grant names another CA than the runner's connector: nothing is asked.
	ca := clmtest.NewFakeCA()
	defer ca.Close()
	dir, _, csrPEM := privateSetup(t, ca, "vault", nil)
	other := stepGrant(t, ca, func(m map[string]interface{}) {
		m["ca"] = map[string]interface{}{"connector": "pretend-ca", "directory_url": ca.URL() + "/v1/pki_int/sign/admins", "backup_connector": nil}
	})
	if _, err := Order(context.Background(), dir, stepJob("ORDER"), other, csrPEM, OrderOptions{}); stepCode(err) != "connector_mismatch" || ca.Issued != 0 {
		t.Fatalf("got %v", err)
	}
}

func TestPrivateCAConfigIsStrict(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "runner.json")
	load := func(c ConnectorConfig) error {
		out, _ := json.Marshal(RunnerConfig{Connectors: map[string]*ConnectorConfig{"ca": &c}})
		_ = os.WriteFile(path, out, 0o600)
		_, err := LoadRunnerConfig(path)
		return err
	}
	const arn = "arn:aws:acm-pca:us-east-1:123456789012:certificate-authority/11111111-2222-4333-8444-555555555555"
	vault := func() ConnectorConfig {
		return ConnectorConfig{Type: "vault", DirectoryURL: "https://vault.example.com:8200/v1/pki_int/sign/web-servers", Vault: &VaultConfig{TokenFile: "/etc/t"}}
	}
	aws := func() ConnectorConfig {
		return ConnectorConfig{Type: "aws-private-ca", DirectoryURL: "https://acm-pca.us-east-1.amazonaws.com/123456789012/certificate-authority/11111111-2222-4333-8444-555555555555",
			AWSPrivateCA: &AWSPrivateCAConfig{CAArn: arn, InstanceRole: true, SigningAlgorithm: "SHA384WITHECDSA", ValidityDays: 90}}
	}
	adcs := func() ConnectorConfig {
		return ConnectorConfig{Type: "adcs", DirectoryURL: "https://ca01.corp.example.com/certsrv", ADCS: &ADCSConfig{Template: "WebServer", CredentialsFile: "/etc/a.json"}}
	}
	for name, c := range map[string]ConnectorConfig{"vault": vault(), "aws": aws(), "adcs": adcs()} {
		if err := load(c); err != nil {
			t.Errorf("%s: the good configuration was refused: %v", name, err)
		}
	}
	bad := map[string]func() ConnectorConfig{
		"an unknown type":         func() ConnectorConfig { c := vault(); c.Type = "ejbca"; return c },
		"vault with a dns part":   func() ConnectorConfig { c := vault(); c.DNS.Provider = "cloudflare"; return c },
		"vault with terms_agreed": func() ConnectorConfig { c := vault(); c.TermsAgreed = true; return c },
		"vault without its part":  func() ConnectorConfig { c := vault(); c.Vault = nil; return c },
		"vault with two CA parts": func() ConnectorConfig { c := vault(); c.ADCS = adcs().ADCS; return c },
		"vault: not a sign address": func() ConnectorConfig {
			c := vault()
			c.DirectoryURL = "https://vault.example.com/v1/pki_int/issue/web"
			return c
		},
		"vault: token and AppRole": func() ConnectorConfig { c := vault(); c.Vault.RoleID = "r"; c.Vault.SecretIDFile = "/etc/s"; return c },
		"vault: AppRole half set":  func() ConnectorConfig { c := vault(); c.Vault = &VaultConfig{RoleID: "r"}; return c },
		"vault: no credential":     func() ConnectorConfig { c := vault(); c.Vault = &VaultConfig{}; return c },
		"vault: a bad ttl":         func() ConnectorConfig { c := vault(); c.Vault.TTL = "forever"; return c },
		"aws: address of another CA": func() ConnectorConfig {
			c := aws()
			c.DirectoryURL = strings.Replace(c.DirectoryURL, "1111", "9999", 1)
			return c
		},
		"aws: not an ARN":           func() ConnectorConfig { c := aws(); c.AWSPrivateCA.CAArn = "my-ca"; return c },
		"aws: two credentials":      func() ConnectorConfig { c := aws(); c.AWSPrivateCA.CredentialsFile = "/etc/aws.json"; return c },
		"aws: no credential":        func() ConnectorConfig { c := aws(); c.AWSPrivateCA.InstanceRole = false; return c },
		"aws: no signing algorithm": func() ConnectorConfig { c := aws(); c.AWSPrivateCA.SigningAlgorithm = ""; return c },
		"aws: no validity":          func() ConnectorConfig { c := aws(); c.AWSPrivateCA.ValidityDays = 0; return c },
		"aws: a CA template": func() ConnectorConfig {
			c := aws()
			c.AWSPrivateCA.TemplateArn = "SubordinateCACertificate_PathLen0"
			return c
		},
		"adcs: not the certsrv path":  func() ConnectorConfig { c := adcs(); c.DirectoryURL = "https://ca01.corp.example.com/"; return c },
		"adcs: a display name":        func() ConnectorConfig { c := adcs(); c.ADCS.Template = "Web Server"; return c },
		"adcs: no credentials file":   func() ConnectorConfig { c := adcs(); c.ADCS.CredentialsFile = ""; return c },
		"acme with a private CA part": func() ConnectorConfig { c := vault(); c.Type = ""; return c },
	}
	for name, make := range bad {
		if err := load(make()); err == nil {
			t.Errorf("accepted: %s", name)
		}
	}
}

func TestAWSPrivateCAAddress(t *testing.T) {
	got, err := AWSPrivateCAAddress("arn:aws-us-gov:acm-pca:us-gov-west-1:123456789012:certificate-authority/11111111-2222-4333-8444-555555555555")
	if err != nil || got != "https://acm-pca.us-gov-west-1.amazonaws.com/123456789012/certificate-authority/11111111-2222-4333-8444-555555555555" {
		t.Fatalf("got %q, %v", got, err)
	}
	// The address must pass the grant's own check of a CA address.
	if !urlRe.MatchString(got) {
		t.Fatal("a grant would refuse the address")
	}
	for _, arn := range []string{
		"arn:aws:acm-pca:us-gov-west-1:123456789012:certificate-authority/11111111-2222-4333-8444-555555555555", // partition and region disagree
		"arn:aws:acm:us-east-1:123456789012:certificate/11111111-2222-4333-8444-555555555555",
		"arn:aws:acm-pca:us-east-1:123456789012:certificate-authority/../x",
	} {
		if _, err := AWSPrivateCAAddress(arn); err == nil {
			t.Errorf("accepted %s", arn)
		}
	}
}
