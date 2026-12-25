package clmtest

// The parts of Azure DNS (public and private zones), Microsoft Entra ID sign-in, Google
// Cloud DNS and Google's token service that the runner uses, served under /az and /g.

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"
)

// Addresses to put in dns.api_base and dns.auth_base.
func (ca *FakeCA) AzureAPIBase() string   { return ca.Server.URL + "/az/arm" }
func (ca *FakeCA) AzureAuthBase() string  { return ca.Server.URL + "/az/login" }
func (ca *FakeCA) GoogleAPIBase() string  { return ca.Server.URL + "/g" }
func (ca *FakeCA) GoogleAuthBase() string { return ca.Server.URL + "/g" }

// GoogleKeyJSON returns a service account key file the pretend Google accepts.
func (ca *FakeCA) GoogleKeyJSON() []byte {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	if ca.googleKey == nil {
		ca.googleKey, _ = rsa.GenerateKey(rand.Reader, 2048)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(ca.googleKey)
	out, _ := json.Marshal(map[string]string{"type": "service_account", "project_id": ca.GoogleProject, "private_key_id": "testkey1",
		"private_key":  string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
		"client_email": ca.GoogleEmail, "token_uri": "https://attacker.example/token"})
	return out
}

// SeedCloudTXT puts a value at a name in the pretend "azure" or "google" zone as if
// someone else had created it.
func (ca *FakeCA) SeedCloudTXT(provider, name, value string) {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	ca.cloudSet(provider, strings.ToLower(name), append(ca.cloudValues(provider, strings.ToLower(name)), value), 300)
	ca.TXTCreated--
}

// CloudTTL returns the TTL of the record set at a name, 0 when there is none.
func (ca *FakeCA) CloudTTL(provider, name string) int {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	return ca.cloudTTL[provider+":"+strings.ToLower(name)]
}

func (ca *FakeCA) cloudValues(provider, name string) []string {
	var out []string
	for id, v := range ca.txt[name] {
		if strings.HasPrefix(id, provider+":") {
			out = append(out, v)
		}
	}
	sort.Strings(out)
	return out
}

// cloudSet replaces the provider's values at a name and keeps the counters.
func (ca *FakeCA) cloudSet(provider, name string, values []string, ttl int) {
	old := map[string]bool{}
	for id, v := range ca.txt[name] {
		if strings.HasPrefix(id, provider+":") {
			old[v] = true
			delete(ca.txt[name], id)
		}
	}
	for _, v := range values {
		if ca.txt[name] == nil {
			ca.txt[name] = map[string]string{}
		}
		ca.txt[name][provider+":"+v] = v
		if !old[v] {
			ca.TXTCreated++
		}
		delete(old, v)
	}
	ca.TXTDeleted += len(old)
	if len(values) > 0 {
		ca.cloudTTL[provider+":"+name] = ttl
	} else {
		delete(ca.cloudTTL, provider+":"+name)
	}
	if len(ca.txt[name]) == 0 {
		delete(ca.txt, name)
	}
	ca.seq++
	ca.cloudETag[provider+":"+name] = fmt.Sprintf("etag-%d", ca.seq)
}

func (ca *FakeCA) newAccessToken(kind string) string {
	ca.seq++
	t := fmt.Sprintf("%s-access-%d", kind, ca.seq)
	ca.accessTokens[t] = kind
	return t
}

func jsonReply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// serveAzure runs with ca.mu held.
func (ca *FakeCA) serveAzure(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	if p == "/az/login/"+ca.AzureTenant+"/oauth2/v2.0/token" && r.Method == http.MethodPost {
		_ = r.ParseForm()
		ca.AzureTokenRequests++
		switch {
		case r.PostForm.Get("grant_type") != "client_credentials" || r.PostForm.Get("scope") != "https://management.azure.com/.default":
			jsonReply(w, 400, map[string]string{"error": "invalid_scope", "error_description": "AADSTS70011: The provided request must include the management scope.\r\nTrace ID: test"})
		case r.PostForm.Get("client_id") != ca.AzureClientID || r.PostForm.Get("client_secret") != ca.AzureSecret:
			jsonReply(w, 401, map[string]string{"error": "invalid_client", "error_description": "AADSTS7000215: Invalid client secret provided.\r\nTrace ID: test"})
		default:
			jsonReply(w, 200, map[string]any{"token_type": "Bearer", "expires_in": 3599, "access_token": ca.newAccessToken("az")})
		}
		return
	}
	fail := func(status int, code, msg string) {
		jsonReply(w, status, map[string]any{"error": map[string]string{"code": code, "message": msg}})
	}
	if strings.HasPrefix(p, "/az/login/") {
		jsonReply(w, 400, map[string]string{"error": "invalid_request", "error_description": "AADSTS90002: Tenant not found."})
		return
	}
	if ca.accessTokens[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")] != "az" {
		fail(401, "InvalidAuthenticationToken", "The access token is invalid.")
		return
	}
	if ca.AzureDeny {
		fail(403, "AuthorizationFailed", "The client does not have authorization to perform action 'Microsoft.Network/dnsZones/TXT/write' over the scope.")
		return
	}
	kind, version := "dnsZones", "2018-05-01"
	if ca.AzurePrivate {
		kind, version = "privateDnsZones", "2020-06-01"
	}
	prefix := "/az/arm/subscriptions/" + ca.AzureSub + "/resourceGroups/" + ca.AzureRG + "/providers/Microsoft.Network/" + kind + "/" + ca.AzureZone + "/TXT/"
	if !strings.HasPrefix(p, prefix) || strings.Contains(strings.TrimPrefix(p, prefix), "/") {
		fail(404, "ResourceNotFound", "The Resource was not found under the resource group.")
		return
	}
	if r.URL.Query().Get("api-version") != version {
		fail(400, "InvalidApiVersionParameter", "The api-version is invalid.")
		return
	}
	rel := strings.ToLower(strings.TrimPrefix(p, prefix))
	name := ca.AzureZone
	if rel != "@" {
		name = rel + "." + ca.AzureZone
	}
	have := ca.cloudValues("azure", name)
	etag := ca.cloudETag["azure:"+name]
	ttlKey, txtKey := "TTL", "TXTRecords"
	if ca.AzurePrivate {
		ttlKey, txtKey = "ttl", "txtRecords"
	}
	view := func() map[string]any {
		var recs []map[string]any
		for _, v := range ca.cloudValues("azure", name) {
			recs = append(recs, map[string]any{"value": []string{v}})
		}
		return map[string]any{"id": p, "name": rel, "etag": ca.cloudETag["azure:"+name],
			"properties": map[string]any{ttlKey: ca.cloudTTL["azure:"+name], txtKey: recs, "fqdn": name + ".", "metadata": ca.AzureMetadata[name]}}
	}
	switch r.Method {
	case http.MethodGet:
		if len(have) == 0 {
			fail(404, "NotFound", "The resource record '"+rel+"' does not exist in resource group.")
			return
		}
		jsonReply(w, 200, view())
	case http.MethodPut:
		if (r.Header.Get("If-None-Match") == "*" && len(have) > 0) || (r.Header.Get("If-Match") != "" && r.Header.Get("If-Match") != etag) {
			fail(412, "PreconditionFailed", "The condition in the request did not match the record set.")
			return
		}
		var body struct {
			Properties struct {
				TTL      int                        `json:"TTL"`
				TXT      []struct{ Value []string } `json:"TXTRecords"`
				Metadata map[string]string          `json:"metadata"`
			} `json:"properties"`
		}
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if json.Unmarshal(raw, &body) != nil || len(body.Properties.TXT) == 0 || body.Properties.TTL <= 0 || !strings.Contains(string(raw), `"`+txtKey+`"`) {
			fail(400, "BadRequest", "The record set is not valid.")
			return
		}
		var values []string
		for _, rec := range body.Properties.TXT {
			values = append(values, strings.Join(rec.Value, ""))
		}
		ca.AzureMetadata[name] = body.Properties.Metadata
		ca.cloudSet("azure", name, values, body.Properties.TTL)
		status := 200
		if len(have) == 0 {
			status = 201
		}
		jsonReply(w, status, view())
	case http.MethodDelete:
		if r.Header.Get("If-Match") != "" && r.Header.Get("If-Match") != etag {
			fail(412, "PreconditionFailed", "The condition in the request did not match the record set.")
			return
		}
		ca.cloudSet("azure", name, nil, 0)
		w.WriteHeader(200)
	default:
		fail(405, "MethodNotAllowed", "Method not allowed.")
	}
}

type gSet struct {
	Name    string   `json:"name"`
	Type    string   `json:"type"`
	TTL     int      `json:"ttl"`
	RRDatas []string `json:"rrdatas"`
}

// serveGoogle runs with ca.mu held.
func (ca *FakeCA) serveGoogle(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	if p == "/g/token" && r.Method == http.MethodPost {
		_ = r.ParseForm()
		ca.GoogleTokenRequests++
		if why := ca.checkGoogleAssertion(r.PostForm.Get("grant_type"), r.PostForm.Get("assertion")); why != "" {
			jsonReply(w, 400, map[string]string{"error": "invalid_grant", "error_description": why})
			return
		}
		jsonReply(w, 200, map[string]any{"token_type": "Bearer", "expires_in": 3599, "access_token": ca.newAccessToken("g")})
		return
	}
	fail := func(status int, state, msg string) {
		jsonReply(w, status, map[string]any{"error": map[string]any{"code": status, "message": msg, "status": state}})
	}
	if ca.accessTokens[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")] != "g" {
		fail(401, "UNAUTHENTICATED", "Request had invalid authentication credentials.")
		return
	}
	if ca.GoogleDeny {
		fail(403, "PERMISSION_DENIED", "Forbidden")
		return
	}
	prefix := "/g/dns/v1/projects/" + ca.GoogleProject + "/managedZones/" + ca.GoogleZone
	if !strings.HasPrefix(p, prefix+"/") {
		fail(404, "NOT_FOUND", "The 'parameters.managedZone' resource named '"+p+"' does not exist.")
		return
	}
	quoted := func(name string) []string {
		var out []string
		for _, v := range ca.cloudValues("google", name) {
			out = append(out, `"`+v+`"`)
		}
		return out
	}
	rest := strings.TrimPrefix(p, prefix)
	switch {
	case r.Method == http.MethodGet && rest == "/rrsets":
		name := strings.ToLower(strings.TrimSuffix(r.URL.Query().Get("name"), "."))
		sets := []gSet{}
		if vals := quoted(name); len(vals) > 0 && r.URL.Query().Get("type") == "TXT" {
			sets = append(sets, gSet{Name: name + ".", Type: "TXT", TTL: ca.cloudTTL["google:"+name], RRDatas: vals})
		}
		jsonReply(w, 200, map[string]any{"kind": "dns#resourceRecordSetsListResponse", "rrsets": sets})
	case r.Method == http.MethodPost && rest == "/changes":
		var body struct {
			Additions []gSet `json:"additions"`
			Deletions []gSet `json:"deletions"`
		}
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if json.Unmarshal(raw, &body) != nil || len(body.Additions) > 1 || len(body.Deletions) > 1 || len(body.Additions)+len(body.Deletions) == 0 {
			fail(400, "INVALID_ARGUMENT", "Invalid change.")
			return
		}
		var name string
		for _, s := range append(append([]gSet{}, body.Additions...), body.Deletions...) {
			n := strings.ToLower(strings.TrimSuffix(s.Name, "."))
			if s.Type != "TXT" || !strings.HasSuffix(s.Name, ".") || len(s.RRDatas) == 0 || s.TTL <= 0 || (name != "" && n != name) {
				fail(400, "INVALID_ARGUMENT", "Invalid value for 'entity.change'.")
				return
			}
			for _, v := range s.RRDatas {
				if len(v) < 2 || !strings.HasPrefix(v, `"`) || !strings.HasSuffix(v, `"`) {
					fail(400, "INVALID_ARGUMENT", "TXT data must be quoted.")
					return
				}
			}
			name = n
		}
		have := quoted(name)
		if len(body.Deletions) == 1 {
			del := append([]string(nil), body.Deletions[0].RRDatas...)
			sort.Strings(del)
			if strings.Join(del, "\n") != strings.Join(have, "\n") || body.Deletions[0].TTL != ca.cloudTTL["google:"+name] {
				fail(412, "FAILED_PRECONDITION", "Precondition not met for 'entity.change.deletions[0]'.")
				return
			}
		} else if len(have) > 0 {
			fail(409, "ALREADY_EXISTS", "The resource 'entity.change.additions[0]' already exists.")
			return
		}
		var values []string
		ttl := 0
		if len(body.Additions) == 1 {
			ttl = body.Additions[0].TTL
			for _, v := range body.Additions[0].RRDatas {
				values = append(values, strings.Trim(v, `"`))
			}
		}
		ca.cloudSet("google", name, values, ttl)
		id := fmt.Sprint(ca.seq)
		ca.gPending[id] = ca.GooglePendingPolls
		status := "done"
		if ca.GooglePendingPolls > 0 {
			status = "pending"
		}
		jsonReply(w, 200, map[string]any{"kind": "dns#change", "id": id, "status": status})
	case r.Method == http.MethodGet && strings.HasPrefix(rest, "/changes/"):
		id := strings.TrimPrefix(rest, "/changes/")
		left, ok := ca.gPending[id]
		if !ok {
			fail(404, "NOT_FOUND", "The change does not exist.")
			return
		}
		status := "done"
		if left > 1 {
			status = "pending"
		}
		ca.gPending[id] = left - 1
		ca.GoogleChangePolls++
		jsonReply(w, 200, map[string]any{"kind": "dns#change", "id": id, "status": status})
	default:
		fail(404, "NOT_FOUND", "Not found.")
	}
}

// checkGoogleAssertion returns "" when the signed statement is one Google would accept.
func (ca *FakeCA) checkGoogleAssertion(grant, assertion string) string {
	parts := strings.Split(assertion, ".")
	if grant != "urn:ietf:params:oauth:grant-type:jwt-bearer" || len(parts) != 3 || ca.googleKey == nil {
		return "Invalid grant type or assertion."
	}
	sig, err := b64.DecodeString(parts[2])
	if err != nil {
		return "Invalid JWT."
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if rsa.VerifyPKCS1v15(&ca.googleKey.PublicKey, crypto.SHA256, digest[:], sig) != nil {
		return "Invalid JWT Signature."
	}
	var header struct{ Alg, Typ, Kid string }
	var claims struct {
		Iss, Scope, Aud string
		Iat, Exp        int64
	}
	h, _ := b64.DecodeString(parts[0])
	c, _ := b64.DecodeString(parts[1])
	if json.Unmarshal(h, &header) != nil || json.Unmarshal(c, &claims) != nil || header.Alg != "RS256" {
		return "Invalid JWT."
	}
	now := time.Now().Unix()
	switch {
	case claims.Iss != ca.GoogleEmail:
		return "Invalid email or User ID."
	case claims.Aud != ca.Server.URL+"/g/token":
		return "Invalid JWT: the audience is not this token address."
	case claims.Scope != "https://www.googleapis.com/auth/ndev.clouddns.readwrite":
		return "Invalid OAuth scope."
	case claims.Exp <= now || claims.Exp-claims.Iat > 3600 || claims.Iat > now+60:
		return "Invalid JWT: Token must be a short-lived token (60 minutes) and in a reasonable timeframe."
	}
	return ""
}
