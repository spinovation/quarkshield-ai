package clm

// Google Cloud DNS as a DNS provider for ACME DNS-01 validation. The same API serves
// public and private managed zones.
//
// Cloud DNS keeps every TXT value of one name in a single record set, and changes are
// sent as "delete this exact set, add that one" in one step, so a change fails cleanly
// when somebody else changed the set in between. Other values at the name are kept.

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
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

const (
	googleDNSAPI          = "https://dns.googleapis.com"
	googleTokenBase       = "https://oauth2.googleapis.com"
	googleDNSScope        = "https://www.googleapis.com/auth/ndev.clouddns.readwrite"
	googleMetadataAddress = "http://metadata.google.internal"
)

var (
	googleProjectRe = regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`)
	googleZoneRe    = regexp.MustCompile(`^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$`)
	googleChangeRe  = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
)

// GoogleKey is the part of a service account key file the runner uses.
type GoogleKey struct {
	Email string
	KeyID string
	Key   *rsa.PrivateKey
}

// readGoogleKeyFile reads a service account key file as Google Cloud writes it, and
// refuses one other users can read. The token address in the file is not used: tokens
// are always asked from Google's own address.
func readGoogleKeyFile(path string) (*GoogleKey, error) {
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
	var file struct {
		Type         string `json:"type"`
		PrivateKeyID string `json:"private_key_id"`
		PrivateKey   string `json:"private_key"`
		ClientEmail  string `json:"client_email"`
	}
	bad := fmt.Errorf("%s is not a service account key file", path)
	if json.Unmarshal(data, &file) != nil || file.Type != "service_account" || !emailRe.MatchString(file.ClientEmail) {
		return nil, bad
	}
	block, _ := pem.Decode([]byte(file.PrivateKey))
	if block == nil {
		return nil, bad
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, bad
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok || key.N.BitLen() < 2048 {
		return nil, bad
	}
	return &GoogleKey{Email: file.ClientEmail, KeyID: file.PrivateKeyID, Key: key}, nil
}

// GoogleServiceAccount asks Google for tokens with a service account key: it signs a
// short-lived statement with the key and exchanges it for a token. authBase replaces the
// token address when it is not empty.
func GoogleServiceAccount(k *GoogleKey, authBase string, client *http.Client) AccessTokenSource {
	return &cachedToken{fetch: func(ctx context.Context) (string, time.Duration, error) {
		base := authBase
		if base == "" {
			base = googleTokenBase
		}
		tokenURL := strings.TrimSuffix(base, "/") + "/token"
		now := time.Now()
		enc := base64.RawURLEncoding
		header, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": k.KeyID})
		claims, _ := json.Marshal(map[string]any{"iss": k.Email, "scope": googleDNSScope, "aud": tokenURL,
			"iat": now.Unix(), "exp": now.Add(10 * time.Minute).Unix()})
		signed := enc.EncodeToString(header) + "." + enc.EncodeToString(claims)
		digest := sha256.Sum256([]byte(signed))
		sig, err := rsa.SignPKCS1v15(rand.Reader, k.Key, crypto.SHA256, digest[:])
		if err != nil {
			return "", 0, errors.New("the service account key could not sign")
		}
		form := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": {signed + "." + enc.EncodeToString(sig)}}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
		if err != nil {
			return "", 0, err
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		hc := client
		if hc == nil {
			hc = plainHTTPClient()
		}
		return requestToken(hc, req, "Google's token service")
	}}
}

// GoogleInstanceServiceAccount reads tokens for the service account of the Compute
// Engine VM the runner is on, from the metadata server. address replaces the metadata
// server address, for tests.
func GoogleInstanceServiceAccount(address string) AccessTokenSource {
	return &cachedToken{fetch: func(ctx context.Context) (string, time.Duration, error) {
		if address == "" {
			address = googleMetadataAddress
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, address+"/computeMetadata/v1/instance/service-accounts/default/token", nil)
		if err != nil {
			return "", 0, err
		}
		req.Header.Set("Metadata-Flavor", "Google")
		return requestToken(metadataHTTPClient(), req, "the Google metadata server (is the runner on a Compute Engine VM with a service account?)")
	}}
}

// GoogleDNS adds and removes TXT values in one Cloud DNS managed zone.
//
// The service account needs dns.resourceRecordSets.list/create/update/delete and
// dns.changes.create/get on the project; the predefined role "DNS Administrator" has
// them.
type GoogleDNS struct {
	APIBase string
	Project string
	Zone    string // the managed zone's name
	Tokens  AccessTokenSource
	HTTP    *http.Client
	// SyncWait is how long to wait for the change to be reported done. Zero means two
	// minutes. PollInterval is the pause between checks; zero means three seconds.
	SyncWait     time.Duration
	PollInterval time.Duration

	mu sync.Mutex
}

type googleRecordSet struct {
	Name    string   `json:"name"`
	Type    string   `json:"type"`
	TTL     int      `json:"ttl"`
	RRDatas []string `json:"rrdatas"`
}

func (g *GoogleDNS) zoneURL() string {
	base := g.APIBase
	if base == "" {
		base = googleDNSAPI
	}
	return strings.TrimSuffix(base, "/") + "/dns/v1/projects/" + g.Project + "/managedZones/" + g.Zone
}

func googleError(status int, data []byte) error {
	var reply struct {
		Error struct {
			Message string `json:"message"`
			Status  string `json:"status"`
			Errors  []struct {
				Reason string `json:"reason"`
			} `json:"errors"`
		} `json:"error"`
	}
	_ = json.Unmarshal(data, &reply)
	if status == http.StatusPreconditionFailed || status == http.StatusConflict {
		return errors.New("the DNS record was changed by someone else at the same moment; the next attempt reads it again")
	}
	code := reply.Error.Status
	if code == "" && len(reply.Error.Errors) > 0 {
		code = reply.Error.Errors[0].Reason
	}
	if code == "" && reply.Error.Message == "" {
		return fmt.Errorf("the DNS provider refused the request: status %d", status)
	}
	return fmt.Errorf("the DNS provider refused the request: %s: %s (status %d)", code, oneLine(reply.Error.Message), status)
}

// current reads the TXT record set at fqdn, or nil when there is none.
func (g *GoogleDNS) current(ctx context.Context, fqdn string) (*googleRecordSet, error) {
	q := url.Values{"name": {fqdn + "."}, "type": {"TXT"}}
	status, data, err := bearerJSON(ctx, g.HTTP, g.Tokens, http.MethodGet, g.zoneURL()+"/rrsets?"+q.Encode(), nil, nil)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, googleError(status, data)
	}
	var reply struct {
		RRSets []googleRecordSet `json:"rrsets"`
	}
	if json.Unmarshal(data, &reply) != nil {
		return nil, errors.New("the DNS provider's list of records could not be read")
	}
	for i := range reply.RRSets {
		s := &reply.RRSets[i]
		if s.Type == "TXT" && strings.EqualFold(strings.TrimSuffix(s.Name, "."), fqdn) {
			return s, nil
		}
	}
	return nil, nil
}

// change sends one change and waits until Cloud DNS reports it done.
func (g *GoogleDNS) change(ctx context.Context, remove, add *googleRecordSet) error {
	body := map[string]any{}
	if remove != nil {
		body["deletions"] = []*googleRecordSet{remove}
	}
	if add != nil {
		body["additions"] = []*googleRecordSet{add}
	}
	status, data, err := bearerJSON(ctx, g.HTTP, g.Tokens, http.MethodPost, g.zoneURL()+"/changes", nil, body)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return googleError(status, data)
	}
	var reply struct {
		ID     string `json:"id"`
		Status string `json:"status"`
	}
	if json.Unmarshal(data, &reply) != nil || !googleChangeRe.MatchString(reply.ID) {
		return errors.New("the DNS provider did not return the change's ID")
	}
	wait, pause := g.SyncWait, g.PollInterval
	if wait <= 0 {
		wait = 2 * time.Minute
	}
	if pause <= 0 {
		pause = 3 * time.Second
	}
	deadline := time.Now().Add(wait)
	id := reply.ID
	for reply.Status != "done" {
		if !time.Now().Before(deadline) {
			return fmt.Errorf("Cloud DNS accepted the change but did not report it done within %s", wait)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(pause):
		}
		status, data, err := bearerJSON(ctx, g.HTTP, g.Tokens, http.MethodGet, g.zoneURL()+"/changes/"+id, nil, nil)
		if err != nil {
			return err
		}
		if status != http.StatusOK {
			return googleError(status, data)
		}
		reply.Status = ""
		if json.Unmarshal(data, &reply) != nil || reply.Status == "" {
			return errors.New("the DNS provider's answer about the change could not be read")
		}
	}
	return nil
}

// Present implements DNSSolver. Values already at the name are kept.
func (g *GoogleDNS) Present(ctx context.Context, fqdn, value string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	set, err := g.current(ctx, fqdn)
	if err != nil {
		return err
	}
	next := &googleRecordSet{Name: fqdn + ".", Type: "TXT", TTL: 60}
	if set != nil {
		for _, v := range set.RRDatas {
			if v == quoteTXT(value) {
				return nil // already there, for example after a run that was cut short
			}
		}
		next.RRDatas = append(next.RRDatas, set.RRDatas...)
		next.TTL = set.TTL // the record set is shared; its TTL stays as it was
	}
	next.RRDatas = append(next.RRDatas, quoteTXT(value))
	return g.change(ctx, set, next)
}

// CleanUp implements DNSSolver. It removes only this value; when it was the last one the
// record set is deleted.
func (g *GoogleDNS) CleanUp(ctx context.Context, fqdn, value string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	set, err := g.current(ctx, fqdn)
	if err != nil || set == nil {
		return err
	}
	var rest []string
	for _, v := range set.RRDatas {
		if v != quoteTXT(value) {
			rest = append(rest, v)
		}
	}
	if len(rest) == len(set.RRDatas) {
		return nil
	}
	if len(rest) == 0 {
		return g.change(ctx, set, nil)
	}
	return g.change(ctx, set, &googleRecordSet{Name: set.Name, Type: "TXT", TTL: set.TTL, RRDatas: rest})
}
