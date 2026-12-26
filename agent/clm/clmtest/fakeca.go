// Package clmtest holds a pretend certificate authority and DNS provider for tests.
//
// FakeCA speaks enough ACME (RFC 8555) and enough of the Cloudflare, Route 53, Azure and Google DNS APIs, of DNS dynamic
// update, and of the Vault, AWS Private CA and AD CS issuing APIs to run a
// whole order on one machine. It checks what a real CA checks about a request: the
// signature, the nonce, the address signed for, and the TXT record. It issues
// certificates from a throwaway CA that nothing trusts. It is never part of a release.
package clmtest

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"time"
)

var b64 = base64.RawURLEncoding

// FakeCA is the pretend CA and DNS provider. Set the knobs before the order starts.
type FakeCA struct {
	Server *httptest.Server
	Token  string // the DNS API token it accepts
	ZoneID string
	// The pretend Route 53: its hosted zone and the access key it accepts.
	R53ZoneID       string
	R53Region       string // empty means us-east-1
	AWSKeyID        string
	AWSSecret       string
	AWSSessionToken string // when set, requests must carry this session token
	R53Deny         bool   // answer every signed request with AccessDenied
	R53PendingPolls int    // how many times a change says PENDING first
	R53Requests     int
	R53ChangePolls  int
	r53TTL          map[string]int
	r53Pending      map[string]int

	// The pretend Azure DNS and Microsoft Entra ID.
	AzureTenant        string
	AzureClientID      string
	AzureSecret        string
	AzureSub           string
	AzureRG            string
	AzureZone          string
	AzurePrivate       bool // the zone is a private DNS zone
	AzureDeny          bool
	AzureTokenRequests int
	AzureMetadata      map[string]map[string]string // record set metadata, by name

	// The pretend Google Cloud DNS and token service.
	GoogleProject       string
	GoogleZone          string
	GoogleEmail         string
	GoogleDeny          bool
	GooglePendingPolls  int
	GoogleChangePolls   int
	GoogleTokenRequests int
	googleKey           *rsa.PrivateKey
	gPending            map[string]int

	accessTokens map[string]string // token -> "az" or "g"
	cloudTTL     map[string]int    // "<provider>:<name>" -> TTL
	cloudETag    map[string]string

	// The pretend private CAs (Vault, AWS Private CA, AD CS) and the pretend name server
	// that takes signed updates. See fakeprivateca.go and fakerfc2136.go.
	Private PrivateCA
	Update  UpdateServer

	mu sync.Mutex
	// Knobs.
	BadNonceOnce bool          // answer the first signed request with badNonce
	RateLimit    bool          // refuse new orders with rateLimited and Retry-After
	ExtraName    string        // add this name to every certificate issued
	WrongKey     bool          // issue for a different key than the request's
	PendingPolls int           // how many times an order says "processing" first
	Lifetime     time.Duration // certificate lifetime, default 90 days
	HideTXT      bool          // the resolver never shows TXT records
	CNAMEs       map[string]string

	nonces   map[string]bool
	accounts map[string]*ecdsa.PublicKey // by account address
	orders   map[string]*order
	txt      map[string]map[string]string // name -> record id -> value
	seq      int
	root     *x509.Certificate
	rootKey  *ecdsa.PrivateKey
	inter    *x509.Certificate
	interKey *ecdsa.PrivateKey

	// What happened, for assertions.
	Issued       int
	OrdersPlaced int
	TXTCreated   int
	TXTDeleted   int
	Accounts     int
}

type order struct {
	id      string
	account string
	names   []string
	valid   map[string]bool
	tokens  map[string]string
	status  string
	polls   int
	chain   string
}

func mustCA(cn string, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	signer, signerKey := tmpl, key
	if parent != nil {
		signer, signerKey = parent, parentKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signer, &key.PublicKey, signerKey)
	if err != nil {
		panic(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c, key
}

// NewFakeCA starts the pretend CA on a local TLS port.
func NewFakeCA() *FakeCA {
	ca := &FakeCA{Token: "test-dns-token", ZoneID: strings.Repeat("ab", 16), R53ZoneID: "Z0TESTZONE0123456789",
		AWSKeyID: "AKIATESTONLY00000000", AWSSecret: "testOnlySecret/notARealKey+0123456789abc", r53TTL: map[string]int{}, r53Pending: map[string]int{},
		AzureTenant: "11111111-1111-4111-8111-111111111111", AzureClientID: "22222222-2222-4222-8222-222222222222",
		AzureSecret: "test~Only.Secret_0123456789", AzureSub: "33333333-3333-4333-8333-333333333333", AzureRG: "dns-rg",
		AzureZone: "example.com", AzureMetadata: map[string]map[string]string{},
		GoogleProject: "pretend-project", GoogleZone: "example-zone", GoogleEmail: "clm-runner@pretend-project.iam.gserviceaccount.com",
		gPending: map[string]int{}, accessTokens: map[string]string{}, cloudTTL: map[string]int{}, cloudETag: map[string]string{},
		nonces:   map[string]bool{},
		accounts: map[string]*ecdsa.PublicKey{}, orders: map[string]*order{}, txt: map[string]map[string]string{}, CNAMEs: map[string]string{}}
	ca.root, ca.rootKey = mustCA("Pretend Root (tests only)", nil, nil)
	ca.inter, ca.interKey = mustCA("Pretend Issuing CA (tests only)", ca.root, ca.rootKey)
	ca.Server = httptest.NewTLSServer(http.HandlerFunc(ca.serve))
	ca.initPrivate()
	return ca
}

// Close stops the server.
func (ca *FakeCA) Close() {
	ca.Server.Close()
	if ca.Update.listener != nil {
		ca.Update.listener.Close()
	}
}

// URL is the server's base address. DirectoryURL and DNSAPIBase hang off it.
func (ca *FakeCA) URL() string          { return ca.Server.URL }
func (ca *FakeCA) DirectoryURL() string { return ca.Server.URL + "/dir" }
func (ca *FakeCA) DNSAPIBase() string   { return ca.Server.URL + "/cf" }

// TLSRootPEM is the certificate a client must trust to reach this server.
func (ca *FakeCA) TLSRootPEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Server.Certificate().Raw})
}

// TXT returns the values currently published for a name.
func (ca *FakeCA) TXT(name string) []string {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	var out []string
	for _, v := range ca.txt[strings.ToLower(name)] {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

// Resolver answers DNS questions from the records this server holds.
type Resolver struct{ ca *FakeCA }

func (ca *FakeCA) Resolver() Resolver { return Resolver{ca} }

func (r Resolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	r.ca.mu.Lock()
	hide := r.ca.HideTXT
	r.ca.mu.Unlock()
	if out := r.ca.TXT(name); len(out) > 0 && !hide {
		return out, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

func (r Resolver) LookupCNAME(_ context.Context, host string) (string, error) {
	r.ca.mu.Lock()
	defer r.ca.mu.Unlock()
	if t, ok := r.ca.CNAMEs[strings.ToLower(host)]; ok {
		return t + ".", nil
	}
	return host + ".", nil
}

func (ca *FakeCA) newNonce() string {
	buf := make([]byte, 12)
	_, _ = rand.Read(buf)
	n := b64.EncodeToString(buf)
	ca.nonces[n] = true
	return n
}

func (ca *FakeCA) problem(w http.ResponseWriter, status int, kind, detail string) {
	w.Header().Set("Replay-Nonce", ca.newNonce())
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"type": "urn:ietf:params:acme:error:" + kind, "detail": detail})
}

func (ca *FakeCA) reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Replay-Nonce", ca.newNonce())
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func thumbprint(pub *ecdsa.PublicKey) string {
	x, y := pub.X.FillBytes(make([]byte, 32)), pub.Y.FillBytes(make([]byte, 32))
	sum := sha256.Sum256([]byte(fmt.Sprintf(`{"crv":"P-256","kty":"EC","x":%q,"y":%q}`, b64.EncodeToString(x), b64.EncodeToString(y))))
	return b64.EncodeToString(sum[:])
}

// verify checks a signed request the way a CA does and returns the payload and account.
func (ca *FakeCA) verify(r *http.Request) (payload []byte, account string, err error) {
	if r.Header.Get("Content-Type") != "application/jose+json" {
		return nil, "", errors.New("malformed: wrong content type")
	}
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	var jws struct{ Protected, Payload, Signature string }
	if json.Unmarshal(raw, &jws) != nil {
		return nil, "", errors.New("malformed: not a signed request")
	}
	ph, _ := b64.DecodeString(jws.Protected)
	var head struct {
		Alg, Nonce, URL, Kid string
		JWK                  *struct{ Crv, Kty, X, Y string }
	}
	if json.Unmarshal(ph, &head) != nil || head.Alg != "ES256" {
		return nil, "", errors.New("malformed: bad header")
	}
	if ca.BadNonceOnce {
		ca.BadNonceOnce = false
		return nil, "", errors.New("badNonce: try again")
	}
	if !ca.nonces[head.Nonce] {
		return nil, "", errors.New("badNonce: unknown or used nonce")
	}
	delete(ca.nonces, head.Nonce)
	if head.URL != ca.Server.URL+r.URL.Path {
		return nil, "", errors.New("unauthorized: signed for a different address")
	}
	var pub *ecdsa.PublicKey
	switch {
	case head.JWK != nil && head.Kid == "":
		x, _ := b64.DecodeString(head.JWK.X)
		y, _ := b64.DecodeString(head.JWK.Y)
		pub = &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
		account = ca.Server.URL + "/acct/" + thumbprint(pub)
	case head.Kid != "" && head.JWK == nil:
		if pub = ca.accounts[head.Kid]; pub == nil {
			return nil, "", errors.New("accountDoesNotExist: unknown account")
		}
		account = head.Kid
	default:
		return nil, "", errors.New("malformed: needs exactly one of jwk and kid")
	}
	sig, _ := b64.DecodeString(jws.Signature)
	if len(sig) != 64 {
		return nil, "", errors.New("malformed: bad signature length")
	}
	digest := sha256.Sum256([]byte(jws.Protected + "." + jws.Payload))
	if !ecdsa.Verify(pub, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		return nil, "", errors.New("unauthorized: bad signature")
	}
	if head.JWK != nil {
		ca.accounts[account] = pub
	}
	payload, _ = b64.DecodeString(jws.Payload)
	return payload, account, nil
}

func (ca *FakeCA) orderView(o *order) map[string]any {
	v := map[string]any{"status": o.status, "finalize": ca.Server.URL + "/finalize/" + o.id, "identifiers": []any{}}
	var authz []string
	for i := range o.names {
		authz = append(authz, fmt.Sprintf("%s/authz/%s/%d", ca.Server.URL, o.id, i))
	}
	v["authorizations"] = authz
	if o.status == "valid" {
		v["certificate"] = ca.Server.URL + "/cert/" + o.id
	}
	return v
}

func (ca *FakeCA) issue(o *order, csr *x509.CertificateRequest) error {
	names := append([]string(nil), o.names...)
	if ca.ExtraName != "" {
		names = append(names, ca.ExtraName)
	}
	var pub any = csr.PublicKey
	if ca.WrongKey {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		pub = &k.PublicKey
	}
	life := ca.Lifetime
	if life == 0 {
		life = 90 * 24 * time.Hour
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 100))
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: o.names[0]}, DNSNames: names,
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(life),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.inter, pub, ca.interKey)
	if err != nil {
		return err
	}
	o.chain = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})) +
		string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.inter.Raw}))
	ca.Issued++
	return nil
}

func (ca *FakeCA) serve(w http.ResponseWriter, r *http.Request) {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	p := r.URL.Path
	if strings.HasPrefix(p, "/cf/") {
		ca.serveDNS(w, r)
		return
	}
	if strings.HasPrefix(p, "/az/") {
		ca.serveAzure(w, r)
		return
	}
	if strings.HasPrefix(p, "/g/") {
		ca.serveGoogle(w, r)
		return
	}
	if strings.HasPrefix(p, "/v1/") || strings.HasPrefix(p, "/pca/") || strings.HasPrefix(p, "/adcs/") {
		ca.servePrivate(w, r)
		return
	}
	if strings.HasPrefix(p, "/r53/") {
		ca.serveRoute53(w, r)
		return
	}
	switch {
	case p == "/dir" && r.Method == http.MethodGet:
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"newNonce": ca.Server.URL + "/nonce", "newAccount": ca.Server.URL + "/acct", "newOrder": ca.Server.URL + "/order"})
		return
	case p == "/nonce":
		w.Header().Set("Replay-Nonce", ca.newNonce())
		return
	}
	if r.Method != http.MethodPost {
		ca.problem(w, 405, "malformed", "POST only")
		return
	}
	payload, account, err := ca.verify(r)
	if err != nil {
		kind, detail, _ := strings.Cut(err.Error(), ": ")
		ca.problem(w, 400, kind, detail)
		return
	}
	parts := strings.Split(strings.Trim(p, "/"), "/")
	switch parts[0] {
	case "acct":
		var a struct {
			TermsOfServiceAgreed bool `json:"termsOfServiceAgreed"`
		}
		_ = json.Unmarshal(payload, &a)
		if !a.TermsOfServiceAgreed {
			ca.problem(w, 403, "userActionRequired", "the terms must be accepted")
			return
		}
		ca.Accounts++
		w.Header().Set("Location", account)
		ca.reply(w, 201, map[string]string{"status": "valid"})
	case "order":
		if ca.RateLimit {
			w.Header().Set("Retry-After", "120")
			ca.problem(w, 429, "rateLimited", "too many certificates already issued")
			return
		}
		var req struct {
			Identifiers []struct{ Type, Value string } `json:"identifiers"`
		}
		if json.Unmarshal(payload, &req) != nil || len(req.Identifiers) == 0 {
			ca.problem(w, 400, "malformed", "no identifiers")
			return
		}
		ca.seq++
		o := &order{id: fmt.Sprintf("o%d", ca.seq), account: account, status: "pending", valid: map[string]bool{}, tokens: map[string]string{}}
		for _, id := range req.Identifiers {
			if id.Type != "dns" || strings.HasSuffix(id.Value, ".invalid") {
				ca.problem(w, 400, "rejectedIdentifier", "the name "+id.Value+" cannot be issued")
				return
			}
			o.names = append(o.names, id.Value)
			buf := make([]byte, 24)
			_, _ = rand.Read(buf)
			o.tokens[id.Value] = b64.EncodeToString(buf)
		}
		ca.orders[o.id] = o
		ca.OrdersPlaced++
		w.Header().Set("Location", ca.Server.URL+"/orderstatus/"+o.id)
		ca.reply(w, 201, ca.orderView(o))
	case "authz", "chal":
		o := ca.orders[parts[1]]
		var i int
		if o == nil || o.account != account || len(parts) != 3 {
			ca.problem(w, 404, "malformed", "no such authorization")
			return
		}
		_, _ = fmt.Sscanf(parts[2], "%d", &i)
		if i < 0 || i >= len(o.names) {
			ca.problem(w, 404, "malformed", "no such authorization")
			return
		}
		name := o.names[i]
		base := strings.TrimPrefix(name, "*.")
		ch := map[string]any{"type": "dns-01", "url": fmt.Sprintf("%s/chal/%s/%d", ca.Server.URL, o.id, i), "token": o.tokens[name], "status": "pending"}
		status := "pending"
		if parts[0] == "chal" {
			// Look for the TXT record, following one CNAME, as a CA would.
			record := "_acme-challenge." + base
			if t, ok := ca.CNAMEs[record]; ok {
				record = t
			}
			sum := sha256.Sum256([]byte(o.tokens[name] + "." + thumbprint(ca.accounts[account])))
			want, found := b64.EncodeToString(sum[:]), false
			for _, v := range ca.txt[record] {
				found = found || v == want
			}
			o.valid[name] = found
			if !found {
				o.status = "invalid"
			}
		}
		if v, done := o.valid[name]; done && v {
			status, ch["status"] = "valid", "valid"
		} else if done {
			status, ch["status"] = "invalid", "invalid"
			ch["error"] = map[string]string{"type": "urn:ietf:params:acme:error:unauthorized", "detail": "no TXT record with the expected value at _acme-challenge." + base}
		}
		if parts[0] == "chal" {
			ca.reply(w, 200, ch)
			return
		}
		ca.reply(w, 200, map[string]any{"status": status, "identifier": map[string]string{"type": "dns", "value": base},
			"wildcard": strings.HasPrefix(name, "*."), "challenges": []any{ch, map[string]any{"type": "http-01", "url": ca.Server.URL + "/unused", "token": "unused-unused-unused"}}})
	case "finalize":
		o := ca.orders[parts[1]]
		if o == nil || o.account != account {
			ca.problem(w, 404, "malformed", "no such order")
			return
		}
		for _, n := range o.names {
			if !o.valid[n] {
				ca.problem(w, 403, "orderNotReady", "not every name is proven")
				return
			}
		}
		var req struct {
			CSR string `json:"csr"`
		}
		_ = json.Unmarshal(payload, &req)
		der, _ := b64.DecodeString(req.CSR)
		csr, err := x509.ParseCertificateRequest(der)
		if err != nil || csr.CheckSignature() != nil {
			ca.problem(w, 400, "badCSR", "the request cannot be read")
			return
		}
		got, want := append([]string(nil), csr.DNSNames...), append([]string(nil), o.names...)
		sort.Strings(got)
		sort.Strings(want)
		if strings.Join(got, ",") != strings.Join(want, ",") {
			ca.problem(w, 400, "badCSR", "the request's names are not the order's names")
			return
		}
		if err := ca.issue(o, csr); err != nil {
			ca.problem(w, 500, "serverInternal", err.Error())
			return
		}
		o.status = "processing"
		ca.reply(w, 200, ca.orderView(o))
	case "orderstatus":
		o := ca.orders[parts[1]]
		if o == nil || o.account != account {
			ca.problem(w, 404, "malformed", "no such order")
			return
		}
		if o.status == "processing" {
			if o.polls >= ca.PendingPolls {
				o.status = "valid"
			}
			o.polls++
		}
		ca.reply(w, 200, ca.orderView(o))
	case "cert":
		o := ca.orders[parts[1]]
		if o == nil || o.account != account || o.status != "valid" {
			ca.problem(w, 404, "malformed", "no such certificate")
			return
		}
		w.Header().Set("Replay-Nonce", ca.newNonce())
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		_, _ = io.WriteString(w, o.chain)
	default:
		ca.problem(w, 404, "malformed", "no such address")
	}
}

// serveDNS is the part of the Cloudflare API the runner uses.
func (ca *FakeCA) serveDNS(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	fail := func(status, code int, msg string) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "errors": []any{map[string]any{"code": code, "message": msg}}, "result": nil})
	}
	if r.Header.Get("Authorization") != "Bearer "+ca.Token {
		fail(403, 9109, "Invalid access token")
		return
	}
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/") // cf zones <id> dns_records [<rec>]
	if len(parts) < 4 || parts[1] != "zones" || parts[2] != ca.ZoneID || parts[3] != "dns_records" {
		fail(404, 7003, "Could not route to the zone")
		return
	}
	switch {
	case r.Method == http.MethodPost && len(parts) == 4:
		var rec struct {
			Type, Name, Content string
			TTL                 int
		}
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16))
		if json.Unmarshal(raw, &rec) != nil || rec.Type != "TXT" || rec.Name == "" {
			fail(400, 1004, "DNS Validation Error")
			return
		}
		ca.seq++
		id := fmt.Sprintf("rec%d", ca.seq)
		name := strings.ToLower(rec.Name)
		if ca.txt[name] == nil {
			ca.txt[name] = map[string]string{}
		}
		ca.txt[name][id] = strings.Trim(rec.Content, `"`)
		ca.TXTCreated++
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "errors": []any{}, "result": map[string]any{"id": id, "name": name}})
	case r.Method == http.MethodDelete && len(parts) == 5:
		for name, recs := range ca.txt {
			if _, ok := recs[parts[4]]; ok {
				delete(recs, parts[4])
				if len(recs) == 0 {
					delete(ca.txt, name)
				}
				ca.TXTDeleted++
				_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "errors": []any{}, "result": map[string]any{"id": parts[4]}})
				return
			}
		}
		fail(404, 81044, "Record does not exist")
	default:
		fail(405, 10000, "Method not allowed")
	}
}
