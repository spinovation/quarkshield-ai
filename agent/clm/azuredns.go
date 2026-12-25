package clm

// Azure DNS as a DNS provider for ACME DNS-01 validation: public zones, and Azure
// Private DNS zones for a private certificate authority that resolves inside the network.
//
// Azure keeps every TXT value of one name in a single record set. The runner reads the
// set, adds or removes its own value, and writes it back only if nobody changed it in
// between (If-Match on the set's ETag). Other values at the name are kept.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"
)

type azureCloud struct{ login, management string }

// azureClouds maps dns.cloud to the sign-in and management addresses.
var azureClouds = map[string]azureCloud{
	"":             {"https://login.microsoftonline.com", "https://management.azure.com"},
	"public":       {"https://login.microsoftonline.com", "https://management.azure.com"},
	"usgovernment": {"https://login.microsoftonline.us", "https://management.usgovcloudapi.net"},
}

var (
	azureGroupRe  = regexp.MustCompile(`^[A-Za-z0-9._()-]{1,90}$`)
	azureSecretRe = regexp.MustCompile(`^[\x21-\x7e]{8,512}$`)
)

const azureMetadataAddress = "http://169.254.169.254"

// AzureCredentials is an app registration (service principal) and one of its secrets.
type AzureCredentials struct {
	TenantID     string `json:"tenant_id"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
}

// readAzureCredentialsFile reads the JSON credentials file and refuses one other users
// can read. Unknown fields are refused.
func readAzureCredentialsFile(path string) (*AzureCredentials, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s can be read by other users; set its mode to 0600", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var c AzureCredentials
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("%s is not a credentials file (JSON with tenant_id, client_id and client_secret)", path)
	}
	if !guidRe.MatchString(c.TenantID) || !guidRe.MatchString(c.ClientID) {
		return nil, fmt.Errorf("%s: tenant_id and client_id must be IDs", path)
	}
	if !azureSecretRe.MatchString(c.ClientSecret) {
		return nil, fmt.Errorf("%s: client_secret is missing or has characters that are not allowed", path)
	}
	return &c, nil
}

// AzureClientSecret asks Microsoft Entra ID for tokens with an app registration's
// secret. authBase replaces the sign-in address when it is not empty.
func AzureClientSecret(c *AzureCredentials, cloud, authBase string, client *http.Client) AccessTokenSource {
	return &cachedToken{fetch: func(ctx context.Context) (string, time.Duration, error) {
		base := authBase
		if base == "" {
			base = azureClouds[cloud].login
		}
		form := url.Values{"grant_type": {"client_credentials"}, "client_id": {c.ClientID}, "client_secret": {c.ClientSecret},
			"scope": {azureClouds[cloud].management + "/.default"}}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(base, "/")+"/"+c.TenantID+"/oauth2/v2.0/token",
			strings.NewReader(form.Encode()))
		if err != nil {
			return "", 0, err
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		hc := client
		if hc == nil {
			hc = plainHTTPClient()
		}
		return requestToken(hc, req, "Microsoft Entra ID")
	}}
}

// AzureManagedIdentity reads tokens for the identity of the Azure VM the runner is on,
// from the instance metadata service. clientID picks a user-assigned identity. address
// replaces the metadata service address, for tests.
func AzureManagedIdentity(cloud, clientID, address string) AccessTokenSource {
	return &cachedToken{fetch: func(ctx context.Context) (string, time.Duration, error) {
		if address == "" {
			address = azureMetadataAddress
		}
		q := url.Values{"api-version": {"2018-02-01"}, "resource": {azureClouds[cloud].management + "/"}}
		if clientID != "" {
			q.Set("client_id", clientID)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, address+"/metadata/identity/oauth2/token?"+q.Encode(), nil)
		if err != nil {
			return "", 0, err
		}
		req.Header.Set("Metadata", "true")
		return requestToken(metadataHTTPClient(), req, "the Azure instance metadata service (is the runner on an Azure VM with an identity?)")
	}}
}

// AzureDNS adds and removes TXT values in one Azure DNS zone.
//
// The identity needs the "DNS Zone Contributor" role on the zone, or "Private DNS Zone
// Contributor" for a private zone.
type AzureDNS struct {
	APIBase        string
	Cloud          string
	SubscriptionID string
	ResourceGroup  string
	Zone           string
	Private        bool
	Tokens         AccessTokenSource
	HTTP           *http.Client

	mu sync.Mutex
}

type azureRecordSet struct {
	ETag       string `json:"etag"`
	Properties struct {
		// The public API spells these TTL and TXTRecords, the private one ttl and
		// txtRecords. Decoding ignores case, so one struct reads both.
		TTL      int               `json:"TTL"`
		TXT      []azureTXT        `json:"TXTRecords"`
		Metadata map[string]string `json:"metadata"`
	} `json:"properties"`
}

type azureTXT struct {
	Value []string `json:"value"`
}

func (t azureTXT) text() string { return strings.Join(t.Value, "") }

// recordURL is the address of the TXT record set for fqdn.
func (az *AzureDNS) recordURL(fqdn string) (string, error) {
	fqdn = strings.ToLower(strings.TrimSuffix(fqdn, "."))
	rel := "@"
	switch {
	case fqdn == az.Zone:
	case strings.HasSuffix(fqdn, "."+az.Zone):
		rel = strings.TrimSuffix(fqdn, "."+az.Zone)
	default:
		return "", fmt.Errorf("%s is not in the DNS zone %s", fqdn, az.Zone)
	}
	base := az.APIBase
	if base == "" {
		base = azureClouds[az.Cloud].management
	}
	kind, version := "dnsZones", "2018-05-01"
	if az.Private {
		kind, version = "privateDnsZones", "2020-06-01"
	}
	return strings.TrimSuffix(base, "/") + "/subscriptions/" + az.SubscriptionID + "/resourceGroups/" + url.PathEscape(az.ResourceGroup) +
		"/providers/Microsoft.Network/" + kind + "/" + az.Zone + "/TXT/" + url.PathEscape(rel) + "?api-version=" + version, nil
}

func azureError(status int, data []byte) error {
	var reply struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
		// Some replies carry the code and message at the top.
		Code    string `json:"code"`
		Message string `json:"message"`
	}
	_ = json.Unmarshal(data, &reply)
	code, msg := reply.Error.Code, reply.Error.Message
	if code == "" {
		code, msg = reply.Code, reply.Message
	}
	if status == http.StatusPreconditionFailed {
		return errors.New("the DNS record was changed by someone else at the same moment; the next attempt reads it again")
	}
	if code == "" {
		return fmt.Errorf("the DNS provider refused the request: status %d", status)
	}
	return fmt.Errorf("the DNS provider refused the request: %s: %s (status %d)", code, oneLine(msg), status)
}

// current reads the record set, or nil when there is none.
func (az *AzureDNS) current(ctx context.Context, address string) (*azureRecordSet, error) {
	status, data, err := bearerJSON(ctx, az.HTTP, az.Tokens, http.MethodGet, address, nil, nil)
	if err != nil {
		return nil, err
	}
	if status == http.StatusNotFound {
		var reply struct {
			Error struct{ Code string } `json:"error"`
			Code  string                `json:"code"`
		}
		_ = json.Unmarshal(data, &reply)
		// "NotFound" is the record set; anything else (the zone, the group) is a mistake
		// in the settings and must not look like an empty name.
		if reply.Error.Code == "NotFound" || reply.Code == "NotFound" {
			return nil, nil
		}
		return nil, azureError(status, data)
	}
	if status != http.StatusOK {
		return nil, azureError(status, data)
	}
	var set azureRecordSet
	if json.Unmarshal(data, &set) != nil || set.ETag == "" {
		return nil, errors.New("the DNS provider's record could not be read")
	}
	return &set, nil
}

// write puts the record set back. A nil old set means "create, and fail if it exists".
func (az *AzureDNS) write(ctx context.Context, address string, old *azureRecordSet, ttl int, records []azureTXT) error {
	ttlKey, txtKey := "TTL", "TXTRecords"
	if az.Private {
		ttlKey, txtKey = "ttl", "txtRecords"
	}
	props := map[string]any{ttlKey: ttl, txtKey: records}
	header := map[string]string{"If-None-Match": "*"}
	if old != nil {
		header = map[string]string{"If-Match": old.ETag}
		if len(old.Properties.Metadata) > 0 {
			props["metadata"] = old.Properties.Metadata
		}
	}
	status, data, err := bearerJSON(ctx, az.HTTP, az.Tokens, http.MethodPut, address, header, map[string]any{"properties": props})
	if err != nil {
		return err
	}
	if status != http.StatusOK && status != http.StatusCreated {
		return azureError(status, data)
	}
	return nil
}

// Present implements DNSSolver. Values already at the name are kept.
func (az *AzureDNS) Present(ctx context.Context, fqdn, value string) error {
	az.mu.Lock()
	defer az.mu.Unlock()
	address, err := az.recordURL(fqdn)
	if err != nil {
		return err
	}
	set, err := az.current(ctx, address)
	if err != nil {
		return err
	}
	if set == nil {
		return az.write(ctx, address, nil, 60, []azureTXT{{Value: []string{value}}})
	}
	for _, r := range set.Properties.TXT {
		if r.text() == value {
			return nil // already there, for example after a run that was cut short
		}
	}
	return az.write(ctx, address, set, set.Properties.TTL, append(set.Properties.TXT, azureTXT{Value: []string{value}}))
}

// CleanUp implements DNSSolver. It removes only this value; when it was the last one the
// record set is deleted.
func (az *AzureDNS) CleanUp(ctx context.Context, fqdn, value string) error {
	az.mu.Lock()
	defer az.mu.Unlock()
	address, err := az.recordURL(fqdn)
	if err != nil {
		return err
	}
	set, err := az.current(ctx, address)
	if err != nil || set == nil {
		return err
	}
	var rest []azureTXT
	for _, r := range set.Properties.TXT {
		if r.text() != value {
			rest = append(rest, r)
		}
	}
	if len(rest) == len(set.Properties.TXT) {
		return nil
	}
	if len(rest) > 0 {
		return az.write(ctx, address, set, set.Properties.TTL, rest)
	}
	status, data, err := bearerJSON(ctx, az.HTTP, az.Tokens, http.MethodDelete, address, map[string]string{"If-Match": set.ETag}, nil)
	if err != nil {
		return err
	}
	if status != http.StatusOK && status != http.StatusNoContent && status != http.StatusNotFound {
		return azureError(status, data)
	}
	return nil
}
