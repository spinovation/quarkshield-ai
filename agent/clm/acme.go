package clm

// A small ACME client (RFC 8555) for the runner: one account key, one order, DNS-01 or
// HTTP-01 validation, one certificate chain back. It can tie a new account to an account
// the customer already has with the CA (external account binding). It uses only the
// standard library.
//
// It can ask the CA when a certificate should be renewed (ARI, RFC 9773), tell the CA
// which certificate an order replaces, and pick up an order it placed before the
// program stopped.
//
// It can ask the CA to revoke a certificate its account ordered.
//
// What it does not do: TLS-ALPN-01.

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

var b64url = base64.RawURLEncoding

// ACMEError is a problem document from the CA (RFC 7807), or a transport failure.
type ACMEError struct {
	Status     int    // HTTP status, 0 for a transport failure
	Type       string // for example urn:ietf:params:acme:error:rateLimited
	Detail     string
	RetryAfter time.Duration // what the CA asked for, 0 if nothing
}

func (e *ACMEError) Error() string {
	t := strings.TrimPrefix(e.Type, "urn:ietf:params:acme:error:")
	if t == "" {
		t = "error"
	}
	if e.Status == 0 {
		return "the certificate authority could not be reached: " + e.Detail
	}
	return fmt.Sprintf("the certificate authority answered %d (%s): %s", e.Status, t, e.Detail)
}

// Code is a short lowercase code for the job result.
func (e *ACMEError) Code() string {
	t := strings.TrimPrefix(e.Type, "urn:ietf:params:acme:error:")
	var b strings.Builder
	for _, r := range t {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r >= 'A' && r <= 'Z':
			b.WriteByte('_')
			b.WriteRune(r + 32)
		}
	}
	if b.Len() == 0 || b.Len() > 35 {
		return "ca_error"
	}
	return "ca_" + b.String()
}

// Temporary reports whether trying again later can help.
func (e *ACMEError) Temporary() bool {
	if e.Status == 0 || e.Status >= 500 || e.Status == 429 {
		return true
	}
	switch strings.TrimPrefix(e.Type, "urn:ietf:params:acme:error:") {
	case "rateLimited", "serverInternal", "badNonce", "connection", "dns", "orderNotReady":
		return true
	}
	return false
}

// DNSSolver publishes and removes the TXT record that proves control of a name.
type DNSSolver interface {
	// Present creates a TXT record named fqdn (no trailing dot) holding value.
	Present(ctx context.Context, fqdn, value string) error
	// CleanUp removes that record. It is called even when Present failed part way.
	CleanUp(ctx context.Context, fqdn, value string) error
}

// HTTPSolver puts the answer to an HTTP-01 challenge where the CA will fetch it:
// http://<name>/.well-known/acme-challenge/<token>, on port 80.
type HTTPSolver interface {
	// Present makes that address answer with keyAuth.
	Present(ctx context.Context, name, token, keyAuth string) error
	// CleanUp takes the answer away. It is called even when Present failed part way.
	CleanUp(ctx context.Context, name, token string) error
}

// EABKey is the key a CA hands out to tie a new ACME account to an account the customer
// already has with it (RFC 8555 section 7.3.4).
type EABKey struct {
	KeyID     string
	MACKey    []byte
	Algorithm string // HS256 (default), HS384 or HS512
}

var eabHashes = map[string]func() hash.Hash{"HS256": sha256.New, "HS384": sha512.New384, "HS512": sha512.New}

// Resolver is the part of DNS the client reads. net.Resolver satisfies it.
type Resolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
	LookupCNAME(ctx context.Context, host string) (string, error)
}

// ACMEClient orders certificates from one CA with one account key.
type ACMEClient struct {
	DirectoryURL string
	AccountKey   *ecdsa.PrivateKey // P-256
	HTTP         *http.Client
	Contact      string // an email address, optional
	// TermsAgreed must be true: the customer, not QuarkShield, accepts the CA's terms.
	TermsAgreed bool

	// Challenge is dns-01 (default) or http-01. dns-01 needs Solver and Resolver, http-01
	// needs HTTPSolver.
	Challenge  string
	HTTPSolver HTTPSolver
	// EAB is used once, when the account is created. An account that already exists for
	// AccountKey is found first, so a one-time key is not sent again.
	EAB *EABKey

	// Replaces is the certificate this order renews. When the CA offers renewal
	// information, the order says so, which lets the CA link the two.
	Replaces *x509.Certificate
	// ResumeURL is an order this account placed earlier for the same request. It is
	// picked up where it stopped; when the CA no longer has it, or it has failed or is
	// for other names, a new order is placed. OnOrder is told the address of the order
	// in use, so the caller can keep it.
	ResumeURL string
	OnOrder   func(orderURL string)

	Solver   DNSSolver
	Resolver Resolver
	// CheckDNS makes the client wait until it can see the TXT record itself before it
	// asks the CA to look. Wait is the longest it waits; with CheckDNS off it is how long
	// it sleeps.
	CheckDNS bool
	Wait     time.Duration
	// FollowCNAME publishes the record at the target of _acme-challenge.<name> when that
	// name is delegated by CNAME to a zone that holds only challenge records.
	FollowCNAME bool

	// Progress is called when the order is placed and while the client waits, so the
	// caller can keep its lease.
	Progress func(stage string)
	// PollInterval is how often the CA is asked about an order. Tests set it low.
	PollInterval time.Duration

	dir     acmeDirectory
	kid     string
	nonce   string
	nowFunc func() time.Time
}

type acmeDirectory struct {
	NewNonce   string `json:"newNonce"`
	NewAccount string `json:"newAccount"`
	NewOrder   string `json:"newOrder"`
	// RenewalInfo is empty when the CA does not offer renewal information.
	RenewalInfo string `json:"renewalInfo"`
	// RevokeCert is empty when the CA does not take revocation requests.
	RevokeCert string `json:"revokeCert"`
	Meta       struct {
		ExternalAccountRequired bool `json:"externalAccountRequired"`
	} `json:"meta"`
}

type acmeOrder struct {
	Status      string `json:"status"`
	Identifiers []struct {
		Type  string `json:"type"`
		Value string `json:"value"`
	} `json:"identifiers"`
	Authorizations []string        `json:"authorizations"`
	Finalize       string          `json:"finalize"`
	Certificate    string          `json:"certificate"`
	Error          json.RawMessage `json:"error"`
}

type acmeAuthz struct {
	Status     string `json:"status"`
	Identifier struct {
		Type  string `json:"type"`
		Value string `json:"value"`
	} `json:"identifier"`
	Wildcard   bool `json:"wildcard"`
	Challenges []struct {
		Type   string          `json:"type"`
		URL    string          `json:"url"`
		Token  string          `json:"token"`
		Status string          `json:"status"`
		Error  json.RawMessage `json:"error"`
	} `json:"challenges"`
}

// NewACMEAccountKey creates the key that identifies the customer's account at the CA.
func NewACMEAccountKey() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

func (c *ACMEClient) httpClient() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: 30 * time.Second}
}

func (c *ACMEClient) poll() time.Duration {
	if c.PollInterval > 0 {
		return c.PollInterval
	}
	return 3 * time.Second
}

func (c *ACMEClient) progress(stage string) {
	if c.Progress != nil {
		c.Progress(stage)
	}
}

// checkURL keeps every request on https. A directory that points elsewhere is refused.
func checkURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return fmt.Errorf("the certificate authority gave an address that is not https: %q", raw)
	}
	return nil
}

func jwkOf(pub *ecdsa.PublicKey) map[string]string {
	size := (pub.Curve.Params().BitSize + 7) / 8
	x, y := pub.X.FillBytes(make([]byte, size)), pub.Y.FillBytes(make([]byte, size))
	return map[string]string{"crv": "P-256", "kty": "EC", "x": b64url.EncodeToString(x), "y": b64url.EncodeToString(y)}
}

// JWKThumbprint is the RFC 7638 thumbprint of an account key.
func JWKThumbprint(pub *ecdsa.PublicKey) string {
	j := jwkOf(pub)
	// Member names in alphabetical order, no spaces.
	text := fmt.Sprintf(`{"crv":%q,"kty":%q,"x":%q,"y":%q}`, j["crv"], j["kty"], j["x"], j["y"])
	sum := sha256.Sum256([]byte(text))
	return b64url.EncodeToString(sum[:])
}

// DNS01Value is the TXT record content for a challenge token.
func DNS01Value(token string, account *ecdsa.PublicKey) string {
	sum := sha256.Sum256([]byte(token + "." + JWKThumbprint(account)))
	return b64url.EncodeToString(sum[:])
}

// KeyAuthorization is the body an HTTP-01 challenge address answers with.
func KeyAuthorization(token string, account *ecdsa.PublicKey) string {
	return token + "." + JWKThumbprint(account)
}

func (c *ACMEClient) challenge() string {
	if c.Challenge == "" {
		return "dns-01"
	}
	return c.Challenge
}

// externalBinding signs the account key with the CA's key for the customer's account.
// minHMACKeyLen is the shortest HMAC key the FIPS 140-3 security policy of the Go
// Cryptographic Module allows (112 bits). The module itself only refuses a shorter
// key in its strict mode, so the code that takes a key from a third party checks.
const minHMACKeyLen = 14

func (c *ACMEClient) externalBinding() (map[string]string, error) {
	alg := c.EAB.Algorithm
	if alg == "" {
		alg = "HS256"
	}
	newHash, ok := eabHashes[alg]
	if !ok || c.EAB.KeyID == "" || len(c.EAB.MACKey) == 0 {
		return nil, errors.New("the external account binding key cannot be used")
	}
	if len(c.EAB.MACKey) < minHMACKeyLen {
		return nil, fmt.Errorf("the external account binding key is %d bytes: a key under %d bytes (112 bits) is not allowed", len(c.EAB.MACKey), minHMACKeyLen)
	}
	jwk, err := json.Marshal(jwkOf(&c.AccountKey.PublicKey))
	if err != nil {
		return nil, err
	}
	ph, err := json.Marshal(map[string]string{"alg": alg, "kid": c.EAB.KeyID, "url": c.dir.NewAccount})
	if err != nil {
		return nil, err
	}
	p64, b := b64url.EncodeToString(ph), b64url.EncodeToString(jwk)
	mac := hmac.New(newHash, c.EAB.MACKey)
	mac.Write([]byte(p64 + "." + b))
	return map[string]string{"protected": p64, "payload": b, "signature": b64url.EncodeToString(mac.Sum(nil))}, nil
}

// ChallengeName is the record name for a DNS name. A wildcard is proven at its base name.
func ChallengeName(name string) string {
	return "_acme-challenge." + strings.TrimPrefix(name, "*.")
}

func (c *ACMEClient) sign(target string, payload []byte, useJWK bool) ([]byte, error) {
	protected := map[string]any{"alg": "ES256", "nonce": c.nonce, "url": target}
	if useJWK {
		protected["jwk"] = jwkOf(&c.AccountKey.PublicKey)
	} else {
		protected["kid"] = c.kid
	}
	ph, err := json.Marshal(protected)
	if err != nil {
		return nil, err
	}
	p64, b := b64url.EncodeToString(ph), b64url.EncodeToString(payload)
	digest := sha256.Sum256([]byte(p64 + "." + b))
	r, s, err := ecdsa.Sign(rand.Reader, c.AccountKey, digest[:])
	if err != nil {
		return nil, err
	}
	sig := append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	return json.Marshal(map[string]string{"protected": p64, "payload": b, "signature": b64url.EncodeToString(sig)})
}

func retryAfter(h http.Header, now time.Time) time.Duration {
	v := h.Get("Retry-After")
	if v == "" {
		return 0
	}
	if n, err := strconv.Atoi(v); err == nil && n >= 0 {
		return time.Duration(n) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil && t.After(now) {
		return t.Sub(now)
	}
	return 0
}

func problemOf(status int, h http.Header, body []byte, now time.Time) *ACMEError {
	e := &ACMEError{Status: status, RetryAfter: retryAfter(h, now)}
	var p struct {
		Type   string `json:"type"`
		Detail string `json:"detail"`
	}
	if json.Unmarshal(body, &p) == nil {
		e.Type, e.Detail = p.Type, p.Detail
	}
	if e.Detail == "" {
		e.Detail = strings.TrimSpace(string(bytes.ToValidUTF8(body[:min(len(body), 200)], nil)))
	}
	return e
}

func (c *ACMEClient) now() time.Time {
	if c.nowFunc != nil {
		return c.nowFunc()
	}
	return time.Now()
}

func (c *ACMEClient) freshNonce(ctx context.Context) error {
	if c.nonce != "" {
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, c.dir.NewNonce, nil)
	if err != nil {
		return err
	}
	res, err := c.httpClient().Do(req)
	if err != nil {
		return &ACMEError{Detail: err.Error()}
	}
	res.Body.Close()
	if c.nonce = res.Header.Get("Replay-Nonce"); c.nonce == "" {
		return &ACMEError{Status: res.StatusCode, Detail: "no nonce was given"}
	}
	return nil
}

// post sends one signed request. payload nil means POST-as-GET. It retries a bad nonce.
func (c *ACMEClient) post(ctx context.Context, target string, payload any, useJWK bool, accept string) (*http.Response, []byte, error) {
	if err := checkURL(target); err != nil {
		return nil, nil, err
	}
	var raw []byte
	if payload != nil {
		var err error
		if raw, err = json.Marshal(payload); err != nil {
			return nil, nil, err
		}
	}
	for attempt := 0; ; attempt++ {
		if err := c.freshNonce(ctx); err != nil {
			return nil, nil, err
		}
		body, err := c.sign(target, raw, useJWK)
		if err != nil {
			return nil, nil, err
		}
		c.nonce = "" // a nonce is good once
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
		if err != nil {
			return nil, nil, err
		}
		req.Header.Set("Content-Type", "application/jose+json")
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		res, err := c.httpClient().Do(req)
		if err != nil {
			return nil, nil, &ACMEError{Detail: err.Error()}
		}
		data, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
		res.Body.Close()
		c.nonce = res.Header.Get("Replay-Nonce")
		if res.StatusCode >= 200 && res.StatusCode <= 299 {
			return res, data, nil
		}
		p := problemOf(res.StatusCode, res.Header, data, c.now())
		if strings.HasSuffix(p.Type, ":badNonce") && attempt < 3 {
			continue
		}
		return nil, nil, p
	}
}

// loadDirectory reads the CA's directory. It needs no account.
func (c *ACMEClient) loadDirectory(ctx context.Context) error {
	if err := checkURL(c.DirectoryURL); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.DirectoryURL, nil)
	if err != nil {
		return err
	}
	res, err := c.httpClient().Do(req)
	if err != nil {
		return &ACMEError{Detail: err.Error()}
	}
	data, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	res.Body.Close()
	if res.StatusCode != 200 {
		return problemOf(res.StatusCode, res.Header, data, c.now())
	}
	if err := json.Unmarshal(data, &c.dir); err != nil {
		return &ACMEError{Status: res.StatusCode, Detail: "the directory could not be read"}
	}
	for _, u := range []string{c.dir.NewNonce, c.dir.NewAccount, c.dir.NewOrder} {
		if err := checkURL(u); err != nil {
			return err
		}
	}
	if c.dir.RenewalInfo != "" {
		return checkURL(c.dir.RenewalInfo)
	}
	return nil
}

func (c *ACMEClient) start(ctx context.Context) error {
	if c.AccountKey == nil || c.AccountKey.Curve != elliptic.P256() {
		return errors.New("the account key must be an ECDSA P-256 key")
	}
	if !c.TermsAgreed {
		return errors.New("the certificate authority's terms have not been accepted in the runner's configuration")
	}
	if err := c.loadDirectory(ctx); err != nil {
		return err
	}
	var err error
	acct := map[string]any{"termsOfServiceAgreed": true}
	if c.Contact != "" {
		acct["contact"] = []string{"mailto:" + c.Contact}
	}
	var ar *http.Response
	if c.EAB != nil || c.dir.Meta.ExternalAccountRequired {
		// The account may be there from an earlier order. A binding key is often good
		// once, so it is sent only when the account has to be created.
		ar, _, err = c.post(ctx, c.dir.NewAccount, map[string]any{"onlyReturnExisting": true}, true, "")
		var ae *ACMEError
		switch {
		case err == nil:
		case errors.As(err, &ae) && strings.HasSuffix(ae.Type, ":accountDoesNotExist"):
			if c.EAB == nil {
				return &ACMEError{Status: 403, Type: "urn:ietf:params:acme:error:externalAccountRequired",
					Detail: "this certificate authority needs an external account binding, and the connector has no eab settings"}
			}
			binding, berr := c.externalBinding()
			if berr != nil {
				return berr
			}
			acct["externalAccountBinding"] = binding
			ar = nil
		default:
			return err
		}
	}
	if ar == nil {
		if ar, _, err = c.post(ctx, c.dir.NewAccount, acct, true, ""); err != nil {
			return err
		}
	}
	if c.kid = ar.Header.Get("Location"); c.kid == "" {
		return &ACMEError{Status: ar.StatusCode, Detail: "the account has no address"}
	}
	return checkURL(c.kid)
}

func (c *ACMEClient) sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return &ACMEError{Detail: "timed out while waiting"}
	case <-t.C:
		return nil
	}
}

// waitVisible waits until this host can see the TXT record, or for Wait when it is not
// asked to check.
func (c *ACMEClient) waitVisible(ctx context.Context, fqdn, value string) error {
	wait := c.Wait
	if !c.CheckDNS {
		if wait > 0 {
			c.progress("waiting for DNS")
			return c.sleep(ctx, wait)
		}
		return nil
	}
	if wait <= 0 {
		wait = 3 * time.Minute
	}
	deadline := c.now().Add(wait)
	for {
		if txts, err := c.Resolver.LookupTXT(ctx, fqdn); err == nil {
			for _, t := range txts {
				if t == value {
					return nil
				}
			}
		}
		if !c.now().Before(deadline) {
			return &ACMEError{Type: "urn:ietf:params:acme:error:dns", Status: 0,
				Detail: fmt.Sprintf("the TXT record %s was created but could not be seen from this host within %s", fqdn, wait)}
		}
		c.progress("waiting for DNS")
		if err := c.sleep(ctx, min(c.poll()*2, 10*time.Second)); err != nil {
			return err
		}
	}
}

func rawProblem(raw json.RawMessage) *ACMEError {
	e := &ACMEError{Status: 403}
	var p struct {
		Type   string `json:"type"`
		Detail string `json:"detail"`
	}
	if len(raw) > 0 && json.Unmarshal(raw, &p) == nil {
		e.Type, e.Detail = p.Type, p.Detail
	}
	if e.Detail == "" {
		e.Detail = "the certificate authority gave no reason"
	}
	return e
}

// solve proves control of one name.
func (c *ACMEClient) solve(ctx context.Context, authzURL string, names map[string]bool) error {
	_, data, err := c.post(ctx, authzURL, nil, false, "")
	if err != nil {
		return err
	}
	var az acmeAuthz
	if err := json.Unmarshal(data, &az); err != nil {
		return &ACMEError{Status: 200, Detail: "an authorization could not be read"}
	}
	name := strings.ToLower(az.Identifier.Value)
	if az.Wildcard {
		name = "*." + name
	}
	// The CA may only ask about names that were ordered. Anything else is not answered.
	if az.Identifier.Type != "dns" || !names[name] {
		return fmt.Errorf("the certificate authority asked to prove %q, which was not ordered", az.Identifier.Value)
	}
	if az.Status == "valid" {
		return nil
	}
	if az.Status != "pending" {
		return &ACMEError{Status: 403, Type: "urn:ietf:params:acme:error:unauthorized", Detail: fmt.Sprintf("the authorization for %s is %s", name, az.Status)}
	}
	kind := c.challenge()
	if kind == "http-01" && az.Wildcard {
		return fmt.Errorf("%s is a wildcard, which can be proven only through DNS", name)
	}
	var chURL, token string
	for _, ch := range az.Challenges {
		if ch.Type == kind {
			chURL, token = ch.URL, ch.Token
		}
	}
	if chURL == "" {
		return fmt.Errorf("the certificate authority offers no %s validation for %s", kind, name)
	}
	if !tokenRe(token) {
		return errors.New("the certificate authority sent a challenge token with characters that are not allowed")
	}
	if kind == "http-01" {
		// The answer is taken away whatever happens next, with its own time limit.
		defer func() {
			cctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			_ = c.HTTPSolver.CleanUp(cctx, name, token)
		}()
		if err := c.HTTPSolver.Present(ctx, name, token, KeyAuthorization(token, &c.AccountKey.PublicKey)); err != nil {
			return fmt.Errorf("the HTTP proof for %s could not be put in place: %w", name, err)
		}
		return c.answer(ctx, authzURL, chURL, name, kind)
	}
	fqdn := ChallengeName(name)
	if c.FollowCNAME {
		if target, err := c.Resolver.LookupCNAME(ctx, fqdn); err == nil {
			if t := strings.TrimSuffix(strings.ToLower(target), "."); t != "" && t != fqdn {
				fqdn = t
			}
		}
	}
	value := DNS01Value(token, &c.AccountKey.PublicKey)
	// The record is removed whatever happens next, with its own time limit.
	defer func() {
		cctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = c.Solver.CleanUp(cctx, fqdn, value)
	}()
	if err := c.Solver.Present(ctx, fqdn, value); err != nil {
		return fmt.Errorf("the DNS record %s could not be created: %w", fqdn, err)
	}
	if err := c.waitVisible(ctx, fqdn, value); err != nil {
		return err
	}
	return c.answer(ctx, authzURL, chURL, name, kind)
}

// answer tells the CA the proof is in place and waits for its verdict.
func (c *ACMEClient) answer(ctx context.Context, authzURL, chURL, name, kind string) error {
	if _, _, err := c.post(ctx, chURL, map[string]any{}, false, ""); err != nil {
		return err
	}
	for {
		res, data, err := c.post(ctx, authzURL, nil, false, "")
		if err != nil {
			return err
		}
		az := acmeAuthz{}
		if err := json.Unmarshal(data, &az); err != nil {
			return &ACMEError{Status: 200, Detail: "an authorization could not be read"}
		}
		switch az.Status {
		case "valid":
			return nil
		case "pending", "processing":
		default:
			for _, ch := range az.Challenges {
				if ch.Type == kind && len(ch.Error) > 0 {
					return rawProblem(ch.Error)
				}
			}
			return &ACMEError{Status: 403, Type: "urn:ietf:params:acme:error:unauthorized", Detail: fmt.Sprintf("the authorization for %s is %s", name, az.Status)}
		}
		c.progress("waiting for validation")
		wait := c.poll()
		if ra := retryAfter(res.Header, c.now()); ra > wait {
			wait = min(ra, time.Minute)
		}
		if err := c.sleep(ctx, wait); err != nil {
			return err
		}
	}
}

func tokenRe(s string) bool {
	if len(s) < 16 || len(s) > 512 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

// Obtain orders one certificate for the signing request and returns the chain in PEM,
// leaf first. The caller has already checked the request against the grant.
func (c *ACMEClient) Obtain(ctx context.Context, csr *x509.CertificateRequest) (string, error) {
	switch c.challenge() {
	case "http-01":
		if c.HTTPSolver == nil {
			return "", errors.New("the runner has no HTTP proof configured")
		}
	case "dns-01":
		if c.Solver == nil || c.Resolver == nil {
			return "", errors.New("the runner has no DNS provider configured")
		}
	default:
		return "", fmt.Errorf("the challenge type %q is not supported", c.Challenge)
	}
	if _, ok := csr.PublicKey.(crypto.PublicKey); !ok || len(csr.DNSNames) == 0 {
		return "", errors.New("the signing request names nothing")
	}
	if err := c.start(ctx); err != nil {
		return "", err
	}
	names := map[string]bool{}
	ids := make([]map[string]string, 0, len(csr.DNSNames))
	for _, n := range csr.DNSNames {
		n = strings.ToLower(n)
		names[n] = true
		ids = append(ids, map[string]string{"type": "dns", "value": n})
	}
	orderURL, order, err := c.resume(ctx, names)
	if err != nil {
		return "", err
	}
	stage := "order picked up"
	if orderURL == "" {
		if orderURL, order, err = c.newOrder(ctx, ids); err != nil {
			return "", err
		}
		stage = "order placed"
	}
	// The address is kept before anything else is done with the order.
	if c.OnOrder != nil {
		c.OnOrder(orderURL)
	}
	c.progress(stage)
	if order.Status == "pending" {
		if len(order.Authorizations) > len(names) {
			return "", errors.New("the certificate authority asked for more proofs than names were ordered")
		}
		// One name at a time: a wildcard and its base name share one record name.
		for _, a := range order.Authorizations {
			if err := c.solve(ctx, a, names); err != nil {
				return "", err
			}
		}
	}
	// An order picked up after the request was sent is already past this point.
	if order.Status == "pending" || order.Status == "ready" {
		if _, _, err := c.post(ctx, order.Finalize, map[string]string{"csr": b64url.EncodeToString(csr.Raw)}, false, ""); err != nil {
			return "", err
		}
	}
	for {
		res, data, err := c.post(ctx, orderURL, nil, false, "")
		if err != nil {
			return "", err
		}
		order = acmeOrder{}
		if err := json.Unmarshal(data, &order); err != nil {
			return "", &ACMEError{Status: 200, Detail: "the order could not be read"}
		}
		if order.Status == "valid" && order.Certificate != "" {
			break
		}
		if order.Status == "invalid" {
			return "", rawProblem(order.Error)
		}
		c.progress("waiting for the certificate")
		wait := c.poll()
		if ra := retryAfter(res.Header, c.now()); ra > wait {
			wait = min(ra, time.Minute)
		}
		if err := c.sleep(ctx, wait); err != nil {
			return "", err
		}
	}
	_, chain, err := c.post(ctx, order.Certificate, nil, false, "application/pem-certificate-chain")
	if err != nil {
		return "", err
	}
	return string(chain), nil
}

// newOrder places an order. When the CA offers renewal information and the order renews
// a certificate, it says which one; a CA that refuses that link is asked again without it.
func (c *ACMEClient) newOrder(ctx context.Context, ids []map[string]string) (string, acmeOrder, error) {
	var order acmeOrder
	payload := map[string]any{"identifiers": ids}
	if c.Replaces != nil && c.dir.RenewalInfo != "" {
		if id, err := ARICertID(c.Replaces); err == nil {
			payload["replaces"] = id
		}
	}
	res, data, err := c.post(ctx, c.dir.NewOrder, payload, false, "")
	var ae *ACMEError
	if _, linked := payload["replaces"]; linked && errors.As(err, &ae) &&
		(ae.Status == 409 || strings.HasSuffix(ae.Type, ":alreadyReplaced") || strings.HasSuffix(ae.Type, ":malformed")) {
		// The link is a courtesy to the CA. The renewal itself must not depend on it.
		delete(payload, "replaces")
		res, data, err = c.post(ctx, c.dir.NewOrder, payload, false, "")
	}
	if err != nil {
		return "", order, err
	}
	orderURL := res.Header.Get("Location")
	if err := checkURL(orderURL); err != nil {
		return "", order, err
	}
	if err := json.Unmarshal(data, &order); err != nil {
		return "", order, &ACMEError{Status: res.StatusCode, Detail: "the order could not be read"}
	}
	return orderURL, order, nil
}

// resume looks at the order named by ResumeURL. It returns an empty address when a new
// order has to be placed: nothing to pick up, the CA no longer has the order, the order
// has failed, or it is for other names. A failure that may pass is returned as an error,
// so the order is kept for the next try.
func (c *ACMEClient) resume(ctx context.Context, names map[string]bool) (string, acmeOrder, error) {
	var order acmeOrder
	if c.ResumeURL == "" || checkURL(c.ResumeURL) != nil || !sameHost(c.ResumeURL, c.dir.NewOrder) {
		return "", order, nil
	}
	_, data, err := c.post(ctx, c.ResumeURL, nil, false, "")
	if err != nil {
		var ae *ACMEError
		if errors.As(err, &ae) && !ae.Temporary() {
			return "", order, nil
		}
		return "", order, err
	}
	if json.Unmarshal(data, &order) != nil || len(order.Identifiers) != len(names) {
		return "", acmeOrder{}, nil
	}
	for _, id := range order.Identifiers {
		if id.Type != "dns" || !names[strings.ToLower(id.Value)] {
			return "", acmeOrder{}, nil
		}
	}
	switch order.Status {
	case "pending", "ready", "processing", "valid":
		if checkURL(order.Finalize) != nil {
			return "", acmeOrder{}, nil
		}
		return c.ResumeURL, order, nil
	}
	return "", acmeOrder{}, nil // invalid, expired or unknown
}

func sameHost(a, b string) bool {
	ua, err1 := url.Parse(a)
	ub, err2 := url.Parse(b)
	return err1 == nil && err2 == nil && ua.Host != "" && strings.EqualFold(ua.Host, ub.Host)
}

// RenewalInfo is what a CA says about when to renew one certificate (RFC 9773).
type RenewalInfo struct {
	WindowStart    time.Time
	WindowEnd      time.Time
	ExplanationURL string
	// RetryAfter is how long the CA asks to wait before the next question, 0 if it
	// did not say.
	RetryAfter time.Duration
}

// ARICertID names a certificate to its CA: the issuer's key identifier and the serial
// number, each in base64 for addresses, joined by a dot.
func ARICertID(cert *x509.Certificate) (string, error) {
	if cert == nil || len(cert.AuthorityKeyId) == 0 || cert.SerialNumber == nil || cert.SerialNumber.Sign() < 0 {
		return "", errors.New("the certificate has no issuer key identifier or no usable serial number")
	}
	serial := cert.SerialNumber.Bytes()
	// The serial as DER holds it: a leading zero byte when the top bit is set.
	if len(serial) == 0 || serial[0]&0x80 != 0 {
		serial = append([]byte{0}, serial...)
	}
	return b64url.EncodeToString(cert.AuthorityKeyId) + "." + b64url.EncodeToString(serial), nil
}

// ErrNoRenewalInfo says the CA does not offer renewal information.
var ErrNoRenewalInfo = errors.New("the certificate authority does not offer renewal information")

// RenewalInfo asks the CA when a certificate it issued should be renewed. The question
// is not signed and needs no account.
func (c *ACMEClient) RenewalInfo(ctx context.Context, cert *x509.Certificate) (*RenewalInfo, error) {
	id, err := ARICertID(cert)
	if err != nil {
		return nil, err
	}
	if err := c.loadDirectory(ctx); err != nil {
		return nil, err
	}
	if c.dir.RenewalInfo == "" {
		return nil, ErrNoRenewalInfo
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(c.dir.RenewalInfo, "/")+"/"+id, nil)
	if err != nil {
		return nil, err
	}
	res, err := c.httpClient().Do(req)
	if err != nil {
		return nil, &ACMEError{Detail: err.Error()}
	}
	data, _ := io.ReadAll(io.LimitReader(res.Body, 1<<16))
	res.Body.Close()
	if res.StatusCode != 200 {
		return nil, problemOf(res.StatusCode, res.Header, data, c.now())
	}
	var body struct {
		SuggestedWindow struct {
			Start time.Time `json:"start"`
			End   time.Time `json:"end"`
		} `json:"suggestedWindow"`
		ExplanationURL string `json:"explanationURL"`
	}
	if err := json.Unmarshal(data, &body); err != nil || body.SuggestedWindow.Start.IsZero() || !body.SuggestedWindow.End.After(body.SuggestedWindow.Start) {
		return nil, &ACMEError{Status: 200, Detail: "the renewal information has no usable window"}
	}
	info := &RenewalInfo{WindowStart: body.SuggestedWindow.Start.UTC(), WindowEnd: body.SuggestedWindow.End.UTC(), RetryAfter: retryAfter(res.Header, c.now())}
	// The explanation is shown to people, so only a plain https address is kept.
	if u, err := url.Parse(body.ExplanationURL); err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil && len(body.ExplanationURL) <= 500 {
		info.ExplanationURL = body.ExplanationURL
	}
	return info, nil
}

// ErrNoRevocation says the CA's directory has no address for revocation requests.
var ErrNoRevocation = errors.New("the certificate authority does not take revocation requests")

// Revoke asks the CA to revoke a certificate that this account ordered, with a reason
// code from RFC 5280. It reports true when the CA says the certificate was revoked
// already, which is the outcome asked for.
//
// The account must exist. One is never created here: an account made for the purpose
// could not have ordered the certificate, and so could not revoke it.
func (c *ACMEClient) Revoke(ctx context.Context, cert *x509.Certificate, reason int) (alreadyRevoked bool, err error) {
	if cert == nil {
		return false, errors.New("no certificate to revoke")
	}
	if c.AccountKey == nil || c.AccountKey.Curve != elliptic.P256() {
		return false, errors.New("the account key must be an ECDSA P-256 key")
	}
	if err := c.loadDirectory(ctx); err != nil {
		return false, err
	}
	if c.dir.RevokeCert == "" {
		return false, ErrNoRevocation
	}
	if err := checkURL(c.dir.RevokeCert); err != nil {
		return false, err
	}
	ar, _, err := c.post(ctx, c.dir.NewAccount, map[string]any{"onlyReturnExisting": true}, true, "")
	if err != nil {
		return false, err
	}
	if c.kid = ar.Header.Get("Location"); c.kid == "" {
		return false, &ACMEError{Status: ar.StatusCode, Detail: "the account has no address"}
	}
	if err := checkURL(c.kid); err != nil {
		return false, err
	}
	_, _, err = c.post(ctx, c.dir.RevokeCert, map[string]any{"certificate": b64url.EncodeToString(cert.Raw), "reason": reason}, false, "")
	var ae *ACMEError
	if errors.As(err, &ae) && strings.HasSuffix(ae.Type, ":alreadyRevoked") {
		return true, nil
	}
	return false, err
}
