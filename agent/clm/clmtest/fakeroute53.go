package clmtest

// The part of the Amazon Route 53 API the runner uses, served under /r53. It checks the
// AWS Signature Version 4 on every request with its own code, separate from the
// runner's, so the two have to agree.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// R53APIBase is the address to put in dns.api_base.
func (ca *FakeCA) R53APIBase() string { return ca.Server.URL + "/r53" }

// SeedTXT puts a value at a name as if someone else had created it.
func (ca *FakeCA) SeedTXT(name, value string) {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	name = strings.ToLower(name)
	if ca.txt[name] == nil {
		ca.txt[name] = map[string]string{}
	}
	ca.txt[name]["r53:"+value] = value
	ca.r53TTL[name] = 300
}

// TTL returns the TTL of the Route 53 record set at a name, 0 when there is none.
func (ca *FakeCA) TTL(name string) int {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	return ca.r53TTL[strings.ToLower(name)]
}

func mac(key []byte, s string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(s))
	return m.Sum(nil)
}

func hexHash(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func strictEscape(s string) string {
	const keep = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~"
	out := ""
	for i := 0; i < len(s); i++ {
		if strings.IndexByte(keep, s[i]) >= 0 {
			out += string(s[i])
		} else {
			out += fmt.Sprintf("%%%02X", s[i])
		}
	}
	return out
}

// checkSigV4 returns "" when the request is signed correctly for this server.
func (ca *FakeCA) checkSigV4(r *http.Request, body []byte) (code, msg string) {
	region := ca.R53Region
	if region == "" {
		region = "us-east-1"
	}
	return ca.checkSigV4For(r, body, region, "route53")
}

// checkSigV4For checks the signature for one region and service.
func (ca *FakeCA) checkSigV4For(r *http.Request, body []byte, region, service string) (code, msg string) {
	auth := r.Header.Get("Authorization")
	const prefix = "AWS4-HMAC-SHA256 "
	if !strings.HasPrefix(auth, prefix) {
		return "MissingAuthenticationToken", "The request has no signature"
	}
	parts := map[string]string{}
	for _, p := range strings.Split(strings.TrimPrefix(auth, prefix), ",") {
		kv := strings.SplitN(strings.TrimSpace(p), "=", 2)
		if len(kv) == 2 {
			parts[kv[0]] = kv[1]
		}
	}
	cred := strings.Split(parts["Credential"], "/")
	if len(cred) != 5 || cred[0] != ca.AWSKeyID {
		return "InvalidClientTokenId", "The security token included in the request is invalid"
	}
	stamp := r.Header.Get("X-Amz-Date")
	when, err := time.Parse("20060102T150405Z", stamp)
	if err != nil || time.Since(when) > 5*time.Minute || time.Since(when) < -5*time.Minute {
		return "RequestExpired", "The request date is too far from the current time"
	}
	if cred[1] != stamp[:8] || cred[2] != region || cred[3] != service || cred[4] != "aws4_request" {
		return "SignatureDoesNotMatch", "Credential should be scoped to " + region + "/" + service
	}
	if ca.AWSSessionToken != "" && r.Header.Get("X-Amz-Security-Token") != ca.AWSSessionToken {
		return "InvalidClientTokenId", "The session token is not valid"
	}
	names := strings.Split(parts["SignedHeaders"], ";")
	has := map[string]bool{}
	canonHeaders := ""
	for _, n := range names {
		has[n] = true
		v := r.Header.Get(n)
		if n == "host" {
			v = r.Host
		}
		canonHeaders += n + ":" + strings.TrimSpace(v) + "\n"
	}
	if !has["host"] || !has["x-amz-date"] || (r.Header.Get("X-Amz-Security-Token") != "" && !has["x-amz-security-token"]) {
		return "SignatureDoesNotMatch", "host, x-amz-date and the session token must be signed"
	}
	var pairs []string
	if r.URL.RawQuery != "" {
		for _, p := range strings.Split(r.URL.RawQuery, "&") {
			kv := strings.SplitN(p, "=", 2)
			k, _ := url.QueryUnescape(kv[0])
			v := ""
			if len(kv) == 2 {
				v, _ = url.QueryUnescape(kv[1])
			}
			pairs = append(pairs, strictEscape(k)+"="+strictEscape(v))
		}
		sort.Strings(pairs)
	}
	canonical := r.Method + "\n" + r.URL.EscapedPath() + "\n" + strings.Join(pairs, "&") + "\n" + canonHeaders + "\n" +
		parts["SignedHeaders"] + "\n" + hexHash(body)
	scope := strings.Join(cred[1:], "/")
	toSign := "AWS4-HMAC-SHA256\n" + stamp + "\n" + scope + "\n" + hexHash([]byte(canonical))
	key := mac(mac(mac(mac([]byte("AWS4"+ca.AWSSecret), cred[1]), cred[2]), cred[3]), cred[4])
	if !hmac.Equal([]byte(hex.EncodeToString(mac(key, toSign))), []byte(parts["Signature"])) {
		return "SignatureDoesNotMatch", "The request signature we calculated does not match the signature you provided"
	}
	return "", ""
}

type r53Set struct {
	Name   string   `xml:"Name"`
	Type   string   `xml:"Type"`
	TTL    int      `xml:"TTL"`
	Values []string `xml:"ResourceRecords>ResourceRecord>Value"`
}

func (ca *FakeCA) r53Values(name string) []string {
	var out []string
	for id, v := range ca.txt[name] {
		if strings.HasPrefix(id, "r53:") {
			out = append(out, `"`+v+`"`)
		}
	}
	sort.Strings(out)
	return out
}

// serveRoute53 runs with ca.mu held.
func (ca *FakeCA) serveRoute53(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/xml")
	fail := func(status int, code, msg string) {
		w.WriteHeader(status)
		fmt.Fprintf(w, `<?xml version="1.0"?><ErrorResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/"><Error><Type>Sender</Type><Code>%s</Code><Message>%s</Message></Error><RequestId>test</RequestId></ErrorResponse>`, code, msg)
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	ca.R53Requests++
	if code, msg := ca.checkSigV4(r, body); code != "" {
		fail(403, code, msg)
		return
	}
	if ca.R53Deny {
		fail(403, "AccessDenied", "User is not authorized to perform this action on the hosted zone")
		return
	}
	p := strings.TrimPrefix(r.URL.Path, "/r53/2013-04-01")
	zone := "/hostedzone/" + ca.R53ZoneID + "/rrset"
	switch {
	case r.Method == http.MethodGet && p == zone:
		q := r.URL.Query()
		want := strings.ToLower(strings.TrimSuffix(q.Get("name"), "."))
		var names []string
		for n := range ca.txt {
			if len(ca.r53Values(n)) > 0 && n >= want {
				names = append(names, n)
			}
		}
		sort.Strings(names)
		out := `<?xml version="1.0"?><ListResourceRecordSetsResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/"><ResourceRecordSets>`
		if len(names) > 0 && q.Get("type") == "TXT" {
			n := names[0]
			out += "<ResourceRecordSet><Name>" + n + ".</Name><Type>TXT</Type><TTL>" + fmt.Sprint(ca.r53TTL[n]) + "</TTL><ResourceRecords>"
			for _, v := range ca.r53Values(n) {
				out += "<ResourceRecord><Value>" + v + "</Value></ResourceRecord>"
			}
			out += "</ResourceRecords></ResourceRecordSet>"
		}
		out += `</ResourceRecordSets><IsTruncated>false</IsTruncated><MaxItems>1</MaxItems></ListResourceRecordSetsResponse>`
		_, _ = io.WriteString(w, out)
	case r.Method == http.MethodPost && p == zone+"/":
		var req struct {
			Changes []struct {
				Action string `xml:"Action"`
				Set    r53Set `xml:"ResourceRecordSet"`
			} `xml:"ChangeBatch>Changes>Change"`
		}
		if xml.Unmarshal(body, &req) != nil || len(req.Changes) != 1 || r.Header.Get("Content-Type") != "application/xml" {
			fail(400, "MalformedInput", "Unexpected list element termination")
			return
		}
		ch := req.Changes[0]
		name := strings.ToLower(strings.TrimSuffix(ch.Set.Name, "."))
		if ch.Set.Type != "TXT" || name == "" || !strings.HasSuffix(ch.Set.Name, ".") || len(ch.Set.Values) == 0 || ch.Set.TTL <= 0 {
			fail(400, "InvalidChangeBatch", "The record set is not valid")
			return
		}
		for _, v := range ch.Set.Values {
			if len(v) < 2 || !strings.HasPrefix(v, `"`) || !strings.HasSuffix(v, `"`) {
				fail(400, "InvalidChangeBatch", "Invalid Resource Record: FATAL problem: InvalidCharacterString (Value should be enclosed in quotation marks)")
				return
			}
		}
		have := ca.r53Values(name)
		switch ch.Action {
		case "UPSERT":
		case "DELETE":
			sorted := append([]string(nil), ch.Set.Values...)
			sort.Strings(sorted)
			if strings.Join(sorted, "\n") != strings.Join(have, "\n") || ch.Set.TTL != ca.r53TTL[name] {
				fail(400, "InvalidChangeBatch", "Tried to delete resource record set but the values provided do not match the current values")
				return
			}
		default:
			fail(400, "InvalidChangeBatch", "Unknown action")
			return
		}
		old := map[string]bool{}
		for id := range ca.txt[name] {
			if strings.HasPrefix(id, "r53:") {
				old[ca.txt[name][id]] = true
				delete(ca.txt[name], id)
			}
		}
		if ch.Action == "UPSERT" {
			if ca.txt[name] == nil {
				ca.txt[name] = map[string]string{}
			}
			for _, v := range ch.Set.Values {
				v = strings.Trim(v, `"`)
				ca.txt[name]["r53:"+v] = v
				if !old[v] {
					ca.TXTCreated++
				}
				delete(old, v)
			}
			ca.r53TTL[name] = ch.Set.TTL
		} else {
			delete(ca.r53TTL, name)
		}
		ca.TXTDeleted += len(old)
		if len(ca.txt[name]) == 0 {
			delete(ca.txt, name)
		}
		ca.seq++
		id := fmt.Sprintf("C%dTEST", ca.seq)
		ca.r53Pending[id] = ca.R53PendingPolls
		status := "INSYNC"
		if ca.R53PendingPolls > 0 {
			status = "PENDING"
		}
		fmt.Fprintf(w, `<?xml version="1.0"?><ChangeResourceRecordSetsResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/"><ChangeInfo><Id>/change/%s</Id><Status>%s</Status><SubmittedAt>2026-01-01T00:00:00Z</SubmittedAt></ChangeInfo></ChangeResourceRecordSetsResponse>`, id, status)
	case r.Method == http.MethodGet && strings.HasPrefix(p, "/change/"):
		id := strings.TrimPrefix(p, "/change/")
		left, ok := ca.r53Pending[id]
		if !ok {
			fail(404, "NoSuchChange", "A change with the specified change ID does not exist")
			return
		}
		status := "INSYNC"
		if left > 1 {
			status = "PENDING"
		}
		ca.r53Pending[id] = left - 1
		ca.R53ChangePolls++
		fmt.Fprintf(w, `<?xml version="1.0"?><GetChangeResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/"><ChangeInfo><Id>/change/%s</Id><Status>%s</Status></ChangeInfo></GetChangeResponse>`, id, status)
	default:
		fail(404, "NoSuchHostedZone", "No hosted zone found with that ID")
	}
}
