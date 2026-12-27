package clm

// DNS providers for ACME DNS-01 validation, and the runner's own configuration.
//
// The runner's configuration is a file on the runner, written by the customer. It holds
// where each CA connector lives and which DNS credential proves control of names. None
// of it comes from QuarkShield, and the DNS credential never leaves the runner.

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"
)

// RunnerConfig is runner.json in the device directory.
type RunnerConfig struct {
	Connectors map[string]*ConnectorConfig `json:"connectors"`
}

// ConnectorConfig describes one CA the runner may order from. A grant names a connector
// and its directory address; the runner orders only when both match an entry here.
type ConnectorConfig struct {
	// Type is acme (default), vault, aws-private-ca or adcs. The last three are private
	// certificate authorities that issue without a DNS proof; see privateca.go.
	Type string `json:"type,omitempty"`
	// DirectoryURL is the CA's address, and must equal the address in the grant: the
	// ACME directory, the Vault signing address, the AWS Private CA's address
	// (AWSPrivateCAAddress) or the AD CS web enrollment address.
	DirectoryURL string `json:"directory_url"`
	// TermsAgreed records that the customer has read and accepted the CA's terms.
	TermsAgreed  bool   `json:"terms_agreed"`
	ContactEmail string `json:"contact_email,omitempty"`
	// CABundleFile is a PEM file of roots to trust for this CA's address, for a private
	// CA. Empty means the system's roots.
	CABundleFile string    `json:"ca_bundle_file,omitempty"`
	DNS          DNSConfig `json:"dns"`
	// DNSCheck is "resolve" (default: wait until this host can see the record) or "wait"
	// (sleep for dns_wait_seconds, for hosts that cannot resolve public names).
	DNSCheck       string `json:"dns_check,omitempty"`
	DNSWaitSeconds int    `json:"dns_wait_seconds,omitempty"`
	// NoFollowCNAME turns off publishing at the CNAME target of _acme-challenge.<name>.
	NoFollowCNAME bool `json:"no_follow_cname,omitempty"`

	// Challenge is how control of the names is proven to an ACME CA: dns-01 (default) or
	// http-01. http-01 uses the http part in place of dns; see httpchallenge.go.
	Challenge string               `json:"challenge,omitempty"`
	HTTP      *HTTPChallengeConfig `json:"http,omitempty"`
	// EAB ties the runner's new ACME account to the customer's account with the CA, for
	// a CA that asks for external account binding.
	EAB *EABConfig `json:"eab,omitempty"`

	// One of these goes with the private CA types.
	Vault        *VaultConfig        `json:"vault,omitempty"`
	AWSPrivateCA *AWSPrivateCAConfig `json:"aws_private_ca,omitempty"`
	ADCS         *ADCSConfig         `json:"adcs,omitempty"`
}

// DNSConfig selects the DNS provider and its credential. Each provider uses its own
// fields; a field that belongs to another provider is refused.
type DNSConfig struct {
	Provider string `json:"provider"` // cloudflare, route53, azure, google or rfc2136

	// ZoneID is the Cloudflare zone ID (32 characters) or the Route 53 hosted zone ID
	// (starts with Z).
	ZoneID string `json:"zone_id,omitempty"`
	// TokenFile holds the Cloudflare API token.
	TokenFile string `json:"token_file,omitempty"`

	// CredentialsFile holds the provider's credential as JSON: an AWS access key for
	// route53, an app registration's secret for azure, a service account key for google.
	CredentialsFile string `json:"credentials_file,omitempty"`

	// InstanceRole makes the runner use the role attached to its EC2 instance for
	// Route 53, in place of a credentials file.
	InstanceRole bool `json:"instance_role,omitempty"`
	// Region is the Route 53 signing region: us-east-1 (default) or us-gov-west-1.
	Region string `json:"region,omitempty"`

	// Zone is the Azure DNS zone name (example.com), the Google Cloud DNS managed
	// zone's name (not its DNS name), or the zone's name on the customer's own name
	// server (rfc2136).
	Zone string `json:"zone,omitempty"`

	// Azure: where the zone is.
	SubscriptionID string `json:"subscription_id,omitempty"`
	ResourceGroup  string `json:"resource_group,omitempty"`
	// Cloud is public (default) or usgovernment.
	Cloud string `json:"cloud,omitempty"`
	// PrivateZone says the zone is an Azure Private DNS zone.
	PrivateZone bool `json:"private_zone,omitempty"`
	// ManagedIdentity makes the runner use the identity of its Azure VM, in place of a
	// credentials file. IdentityClientID picks a user-assigned identity.
	ManagedIdentity  bool   `json:"managed_identity,omitempty"`
	IdentityClientID string `json:"identity_client_id,omitempty"`

	// Google: the project that holds the managed zone.
	Project string `json:"project,omitempty"`
	// InstanceServiceAccount makes the runner use the service account of its Google
	// Compute Engine VM, in place of a credentials file.
	InstanceServiceAccount bool `json:"instance_service_account,omitempty"`

	// rfc2136: the zone's primary name server as host:port, and the TSIG key that signs
	// the updates. The secret file holds the key's base64 secret.
	Server         string `json:"server,omitempty"`
	TSIGKeyName    string `json:"tsig_key_name,omitempty"`
	TSIGAlgorithm  string `json:"tsig_algorithm,omitempty"`
	TSIGSecretFile string `json:"tsig_secret_file,omitempty"`

	// APIBase replaces the provider's public API address, and AuthBase the address
	// tokens are asked from (azure and google), for an API gateway or a test.
	APIBase  string `json:"api_base,omitempty"`
	AuthBase string `json:"auth_base,omitempty"`
}

var zoneIDRe = regexp.MustCompile(`^[0-9a-f]{32}$`)
var emailRe = regexp.MustCompile(`^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}$`)

// LoadRunnerConfig reads and checks runner.json. Unknown fields are refused, so a typing
// mistake cannot silently switch a safeguard off.
func LoadRunnerConfig(path string) (*RunnerConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var cfg RunnerConfig
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("%s: %v", path, err)
	}
	if len(cfg.Connectors) == 0 {
		return nil, fmt.Errorf("%s names no connectors", path)
	}
	for name, c := range cfg.Connectors {
		at := fmt.Sprintf("%s: connector %q", path, name)
		if !idRe.MatchString(name) || c == nil {
			return nil, fmt.Errorf("%s: the name must be lowercase letters, digits, dots, dashes or underscores", at)
		}
		if !urlRe.MatchString(c.DirectoryURL) {
			return nil, fmt.Errorf("%s: directory_url must be an https address", at)
		}
		if c.ContactEmail != "" && !emailRe.MatchString(c.ContactEmail) {
			return nil, fmt.Errorf("%s: contact_email is not an email address", at)
		}
		if c.Type != "" && c.Type != "acme" {
			if c.Challenge != "" || c.HTTP != nil || c.EAB != nil {
				return nil, fmt.Errorf("%s: challenge, http and eab are used only with an ACME connector", at)
			}
			if err := c.checkPrivateCA(); err != nil {
				return nil, fmt.Errorf("%s: %v", at, err)
			}
			continue
		}
		if c.Vault != nil || c.AWSPrivateCA != nil || c.ADCS != nil {
			return nil, fmt.Errorf("%s: vault, aws_private_ca and adcs need the matching type", at)
		}
		if err := c.checkChallenge(); err != nil {
			return nil, fmt.Errorf("%s: %v", at, err)
		}
		if c.Challenge == "http-01" {
			continue
		}
		if c.DNSCheck != "" && c.DNSCheck != "resolve" && c.DNSCheck != "wait" {
			return nil, fmt.Errorf("%s: dns_check must be resolve or wait", at)
		}
		if c.DNSWaitSeconds < 0 || c.DNSWaitSeconds > 3600 {
			return nil, fmt.Errorf("%s: dns_wait_seconds must be from 0 to 3600", at)
		}
		if err := c.DNS.check(); err != nil {
			return nil, fmt.Errorf("%s: %v", at, err)
		}
	}
	return &cfg, nil
}

// readSecretFile reads a credential and refuses a file other users can read.
func readSecretFile(path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("%s can be read by other users; set its mode to 0600", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	s := strings.TrimSpace(string(data))
	if s == "" || strings.ContainsAny(s, " \t\r\n") {
		return "", fmt.Errorf("%s does not hold one token", path)
	}
	return s, nil
}

// HTTPClientFor builds the HTTP client for a connector: its own roots when a bundle is
// configured, no redirects to another address, TLS 1.2 or later.
func (c *ConnectorConfig) HTTPClientFor() (*http.Client, error) {
	tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, Proxy: http.ProxyFromEnvironment,
		TLSHandshakeTimeout: 15 * time.Second, ResponseHeaderTimeout: 30 * time.Second}
	if c.CABundleFile != "" {
		pemData, err := os.ReadFile(c.CABundleFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemData) {
			return nil, fmt.Errorf("%s holds no certificates", c.CABundleFile)
		}
		tr.TLSClientConfig.RootCAs = pool
	}
	return &http.Client{Timeout: 45 * time.Second, Transport: tr, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" || len(via) > 3 {
			return http.ErrUseLastResponse
		}
		return nil
	}}, nil
}

const cloudflareAPI = "https://api.cloudflare.com/client/v4"

// Cloudflare creates and removes TXT records in one zone through the Cloudflare API.
// The token needs only "Zone / DNS / Edit" on that zone.
type Cloudflare struct {
	APIBase string
	ZoneID  string
	Token   string
	HTTP    *http.Client

	mu      sync.Mutex
	records map[string]string // "fqdn value" -> record id
}

type cloudflareReply struct {
	Success bool `json:"success"`
	Errors  []struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"errors"`
	Result json.RawMessage `json:"result"`
}

func (cf *Cloudflare) do(ctx context.Context, method, path string, body any) (json.RawMessage, error) {
	base := cf.APIBase
	if base == "" {
		base = cloudflareAPI
	}
	var rd io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rd = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimSuffix(base, "/")+path, rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+cf.Token)
	req.Header.Set("Content-Type", "application/json")
	client := cf.HTTP
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	res, err := client.Do(req)
	if err != nil {
		// The error text of a failed request can hold the address, never the token.
		return nil, fmt.Errorf("the DNS provider could not be reached: %v", err)
	}
	defer res.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	var reply cloudflareReply
	if json.Unmarshal(data, &reply) != nil || !reply.Success {
		msg := fmt.Sprintf("status %d", res.StatusCode)
		if len(reply.Errors) > 0 {
			msg = fmt.Sprintf("%s (code %d)", reply.Errors[0].Message, reply.Errors[0].Code)
		}
		return nil, fmt.Errorf("the DNS provider refused the request: %s", msg)
	}
	return reply.Result, nil
}

// Present implements DNSSolver.
func (cf *Cloudflare) Present(ctx context.Context, fqdn, value string) error {
	result, err := cf.do(ctx, http.MethodPost, "/zones/"+cf.ZoneID+"/dns_records",
		map[string]any{"type": "TXT", "name": fqdn, "content": `"` + value + `"`, "ttl": 60})
	if err != nil {
		return err
	}
	var rec struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(result, &rec) != nil || rec.ID == "" {
		return errors.New("the DNS provider did not return the new record's ID")
	}
	cf.mu.Lock()
	if cf.records == nil {
		cf.records = map[string]string{}
	}
	cf.records[fqdn+" "+value] = rec.ID
	cf.mu.Unlock()
	return nil
}

// CleanUp implements DNSSolver. It removes only the record this process created.
func (cf *Cloudflare) CleanUp(ctx context.Context, fqdn, value string) error {
	cf.mu.Lock()
	id := cf.records[fqdn+" "+value]
	delete(cf.records, fqdn+" "+value)
	cf.mu.Unlock()
	if id == "" {
		return nil
	}
	_, err := cf.do(ctx, http.MethodDelete, "/zones/"+cf.ZoneID+"/dns_records/"+url.PathEscape(id), nil)
	return err
}
