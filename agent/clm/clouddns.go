package clm

// What the DNS providers share: the check of the dns part of runner.json, the choice of
// provider, and access tokens for the providers that use them (Azure and Google).

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	guidRe        = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	dnsZoneNameRe = regexp.MustCompile(`^([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}$`)
)

// dnsFields lists, per provider, the fields of DNSConfig it uses.
var dnsFields = map[string][]string{
	"cloudflare": {"zone_id", "token_file"},
	"route53":    {"zone_id", "credentials_file", "instance_role", "region"},
	"azure":      {"zone", "subscription_id", "resource_group", "cloud", "private_zone", "credentials_file", "managed_identity", "identity_client_id", "auth_base"},
	"google":     {"zone", "project", "credentials_file", "instance_service_account", "auth_base"},
	"rfc2136":    {"zone", "server", "tsig_key_name", "tsig_algorithm", "tsig_secret_file"},
}

// check refuses a dns block that is incomplete or that sets a field of another provider.
func (d *DNSConfig) check() error {
	allowed, ok := dnsFields[d.Provider]
	if !ok {
		return errors.New("dns.provider must be cloudflare, route53, azure, google or rfc2136")
	}
	set := map[string]bool{
		"zone_id": d.ZoneID != "", "token_file": d.TokenFile != "", "credentials_file": d.CredentialsFile != "",
		"instance_role": d.InstanceRole, "region": d.Region != "", "zone": d.Zone != "",
		"subscription_id": d.SubscriptionID != "", "resource_group": d.ResourceGroup != "", "cloud": d.Cloud != "",
		"private_zone": d.PrivateZone, "managed_identity": d.ManagedIdentity, "identity_client_id": d.IdentityClientID != "",
		"project": d.Project != "", "instance_service_account": d.InstanceServiceAccount, "auth_base": d.AuthBase != "",
		"server": d.Server != "", "tsig_key_name": d.TSIGKeyName != "", "tsig_algorithm": d.TSIGAlgorithm != "",
		"tsig_secret_file": d.TSIGSecretFile != "",
	}
	names := make([]string, 0, len(set))
	for name := range set {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		used := false
		for _, a := range allowed {
			used = used || a == name
		}
		if set[name] && !used {
			return fmt.Errorf("dns.%s is not used with the %s provider", name, d.Provider)
		}
	}
	switch d.Provider {
	case "cloudflare":
		if !zoneIDRe.MatchString(d.ZoneID) {
			return errors.New("dns.zone_id must be the 32-character zone ID")
		}
		if d.TokenFile == "" {
			return errors.New("dns.token_file is required")
		}
	case "route53":
		if !route53ZoneRe.MatchString(d.ZoneID) {
			return errors.New("dns.zone_id must be the Route 53 hosted zone ID (it starts with Z)")
		}
		if (d.CredentialsFile != "") == d.InstanceRole {
			return errors.New("set exactly one of dns.credentials_file and dns.instance_role")
		}
		if _, ok := route53Regions[d.Region]; d.Region != "" && !ok {
			return errors.New("dns.region must be us-east-1 or us-gov-west-1")
		}
	case "azure":
		if !dnsZoneNameRe.MatchString(d.Zone) {
			return errors.New("dns.zone must be the DNS zone's name in lower case, for example example.com")
		}
		if !guidRe.MatchString(d.SubscriptionID) {
			return errors.New("dns.subscription_id must be the subscription's ID")
		}
		if !azureGroupRe.MatchString(d.ResourceGroup) {
			return errors.New("dns.resource_group must be the name of the resource group that holds the zone")
		}
		if _, ok := azureClouds[d.Cloud]; d.Cloud != "" && !ok {
			return errors.New("dns.cloud must be public or usgovernment")
		}
		if (d.CredentialsFile != "") == d.ManagedIdentity {
			return errors.New("set exactly one of dns.credentials_file and dns.managed_identity")
		}
		if d.IdentityClientID != "" && (!d.ManagedIdentity || !guidRe.MatchString(d.IdentityClientID)) {
			return errors.New("dns.identity_client_id is the client ID of a user-assigned identity and needs dns.managed_identity")
		}
	case "google":
		if !googleZoneRe.MatchString(d.Zone) {
			return errors.New("dns.zone must be the managed zone's name (lower case letters, digits and dashes), not its DNS name")
		}
		if !googleProjectRe.MatchString(d.Project) {
			return errors.New("dns.project must be the project ID")
		}
		if (d.CredentialsFile != "") == d.InstanceServiceAccount {
			return errors.New("set exactly one of dns.credentials_file and dns.instance_service_account")
		}
	case "rfc2136":
		if !dnsZoneNameRe.MatchString(d.Zone) {
			return errors.New("dns.zone must be the zone's name in lower case, for example example.com")
		}
		if m := dnsServerRe.FindStringSubmatch(d.Server); m == nil || !validPort(m[3]) {
			return errors.New("dns.server must be the zone's primary name server as host:port, for example ns1.example.com:53")
		}
		if _, err := packName(d.TSIGKeyName); err != nil || !tsigKeyRe.MatchString(d.TSIGKeyName) {
			return errors.New("dns.tsig_key_name must be the TSIG key's name in lower case")
		}
		if _, ok := tsigHashes[d.TSIGAlgorithm]; d.TSIGAlgorithm != "" && !ok {
			return errors.New("dns.tsig_algorithm must be hmac-sha256, hmac-sha384 or hmac-sha512")
		}
		if d.TSIGSecretFile == "" {
			return errors.New("dns.tsig_secret_file is required")
		}
		if d.APIBase != "" {
			return errors.New("dns.api_base is not used with the rfc2136 provider")
		}
	}
	if d.APIBase != "" && !urlRe.MatchString(d.APIBase) {
		return errors.New("dns.api_base must be an https address")
	}
	if d.AuthBase != "" && !urlRe.MatchString(d.AuthBase) {
		return errors.New("dns.auth_base must be an https address")
	}
	return nil
}

// Solver builds the DNS provider for a connector. client is used only for an address
// the connector names itself (dns.api_base, dns.auth_base); the public APIs are reached
// with the system's roots.
func (c *ConnectorConfig) Solver(client *http.Client) (DNSSolver, error) {
	d := c.DNS
	api, auth := client, client
	if d.APIBase == "" {
		api = nil
	}
	if d.AuthBase == "" {
		auth = nil
	}
	switch d.Provider {
	case "route53":
		r := &Route53{APIBase: d.APIBase, Region: d.Region, ZoneID: d.ZoneID, HTTP: api}
		if d.InstanceRole {
			r.Credentials = &InstanceRoleCredentials{}
			return r, nil
		}
		creds, err := readAWSCredentialsFile(d.CredentialsFile)
		if err != nil {
			return nil, err
		}
		r.Credentials = staticAWSCredentials{creds}
		return r, nil
	case "azure":
		az := &AzureDNS{APIBase: d.APIBase, Cloud: d.Cloud, SubscriptionID: d.SubscriptionID, ResourceGroup: d.ResourceGroup,
			Zone: d.Zone, Private: d.PrivateZone, HTTP: api}
		if d.ManagedIdentity {
			az.Tokens = AzureManagedIdentity(d.Cloud, d.IdentityClientID, "")
			return az, nil
		}
		creds, err := readAzureCredentialsFile(d.CredentialsFile)
		if err != nil {
			return nil, err
		}
		az.Tokens = AzureClientSecret(creds, d.Cloud, d.AuthBase, auth)
		return az, nil
	case "google":
		g := &GoogleDNS{APIBase: d.APIBase, Project: d.Project, Zone: d.Zone, HTTP: api}
		if d.InstanceServiceAccount {
			g.Tokens = GoogleInstanceServiceAccount("")
			return g, nil
		}
		key, err := readGoogleKeyFile(d.CredentialsFile)
		if err != nil {
			return nil, err
		}
		g.Tokens = GoogleServiceAccount(key, d.AuthBase, auth)
		return g, nil
	case "rfc2136":
		secret, err := readTSIGSecret(d.TSIGSecretFile)
		if err != nil {
			return nil, err
		}
		return &RFC2136{Server: d.Server, Zone: d.Zone, KeyName: d.TSIGKeyName, Algorithm: d.TSIGAlgorithm, Secret: secret}, nil
	default:
		token, err := readSecretFile(d.TokenFile)
		if err != nil {
			return nil, err
		}
		return &Cloudflare{APIBase: d.APIBase, ZoneID: d.ZoneID, Token: token, HTTP: api}, nil
	}
}

// AccessTokenSource gives the bearer token to send with the next request.
type AccessTokenSource interface {
	Token(ctx context.Context) (string, error)
}

// cachedToken keeps a token until five minutes before it ends.
type cachedToken struct {
	fetch func(ctx context.Context) (token string, life time.Duration, err error)

	mu      sync.Mutex
	token   string
	expires time.Time
}

func (c *cachedToken) Token(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token != "" && time.Until(c.expires) > 5*time.Minute {
		return c.token, nil
	}
	token, life, err := c.fetch(ctx)
	if err != nil {
		return "", err
	}
	if token == "" || strings.ContainsAny(token, " \t\r\n") {
		return "", errors.New("the token service returned a token that cannot be used")
	}
	c.token, c.expires = token, time.Now().Add(life)
	return token, nil
}

func plainHTTPClient() *http.Client {
	return &http.Client{Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// metadataHTTPClient reaches the metadata service on the machine itself: no proxy, and
// a short limit so a runner that is not in that cloud fails quickly.
func metadataHTTPClient() *http.Client {
	return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// requestToken sends a token request and reads the usual OAuth reply. who names the
// service in error text. The request's body can hold a secret; nothing of the request is
// put in an error.
func requestToken(client *http.Client, req *http.Request, who string) (string, time.Duration, error) {
	res, err := client.Do(req)
	if err != nil {
		return "", 0, fmt.Errorf("%s could not be reached", who)
	}
	defer res.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	var reply struct {
		AccessToken string          `json:"access_token"`
		ExpiresIn   json.RawMessage `json:"expires_in"` // a number, or a number in quotes
		Error       string          `json:"error"`
		Description string          `json:"error_description"`
	}
	_ = json.Unmarshal(data, &reply)
	if res.StatusCode != 200 || reply.AccessToken == "" {
		msg := fmt.Sprintf("status %d", res.StatusCode)
		if reply.Error != "" {
			msg = reply.Error
			if d := strings.TrimSpace(strings.SplitN(reply.Description, "\n", 2)[0]); d != "" {
				msg += ": " + oneLine(d)
			}
		}
		return "", 0, fmt.Errorf("%s did not give a token: %s", who, msg)
	}
	seconds, _ := strconv.Atoi(strings.Trim(string(reply.ExpiresIn), `"`))
	return reply.AccessToken, time.Duration(seconds) * time.Second, nil
}

// bearerJSON sends one JSON request with a bearer token and returns the status and body.
func bearerJSON(ctx context.Context, client *http.Client, tokens AccessTokenSource, method, address string, header map[string]string, body any) (int, []byte, error) {
	token, err := tokens.Token(ctx)
	if err != nil {
		return 0, nil, fmt.Errorf("the DNS credential could not be used: %v", err)
	}
	var rd io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		rd = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, address, rd)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range header {
		req.Header.Set(k, v)
	}
	if client == nil {
		client = plainHTTPClient()
	}
	res, err := client.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("the DNS provider could not be reached: %v", err)
	}
	defer res.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	return res.StatusCode, data, nil
}
