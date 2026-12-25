package clm

// Amazon Route 53 as a DNS provider for ACME DNS-01 validation.
//
// Route 53 keeps every TXT value of one name in a single record set, so adding a value
// means writing the whole set back with the new value in it, and removing a value means
// writing the set back without it. Values other people put at the same name are kept.
//
// Requests are signed with AWS Signature Version 4, written here with the standard
// library only. The credential is read on the runner and never leaves it.

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const route53APIVersion = "2013-04-01"

// route53Regions maps the signing region to the public API address. Route 53 is one
// global service per AWS partition, so there are few of them.
var route53Regions = map[string]string{
	"us-east-1":     "https://route53.amazonaws.com",
	"us-gov-west-1": "https://route53.us-gov.amazonaws.com",
}

var (
	route53ZoneRe  = regexp.MustCompile(`^Z[A-Z0-9]{1,31}$`)
	awsKeyIDRe     = regexp.MustCompile(`^[A-Z0-9]{16,128}$`)
	awsSecretRe    = regexp.MustCompile(`^[A-Za-z0-9/+=]{16,256}$`)
	awsTokenRe     = regexp.MustCompile(`^[A-Za-z0-9/+=]+$`)
	route53ChangeR = regexp.MustCompile(`^[A-Z0-9]{1,64}$`)
	awsRoleNameRe  = regexp.MustCompile(`^[A-Za-z0-9+=,.@_-]{1,64}$`)
)

// AWSCredentials is one access key, with a session token when it is temporary.
type AWSCredentials struct {
	AccessKeyID     string `json:"access_key_id"`
	SecretAccessKey string `json:"secret_access_key"`
	SessionToken    string `json:"session_token,omitempty"`
}

func (c *AWSCredentials) check() error {
	if !awsKeyIDRe.MatchString(c.AccessKeyID) {
		return errors.New("access_key_id is not an AWS access key ID")
	}
	if !awsSecretRe.MatchString(c.SecretAccessKey) {
		return errors.New("secret_access_key is missing or has characters that are not allowed")
	}
	if c.SessionToken != "" && (len(c.SessionToken) > 4096 || !awsTokenRe.MatchString(c.SessionToken)) {
		return errors.New("session_token has characters that are not allowed")
	}
	return nil
}

// readAWSCredentialsFile reads a JSON credentials file and refuses one other users can
// read. Unknown fields are refused.
func readAWSCredentialsFile(path string) (*AWSCredentials, error) {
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
	var c AWSCredentials
	if err := dec.Decode(&c); err != nil {
		// A decoding error can quote part of the file, so it is not passed on.
		return nil, fmt.Errorf("%s is not a credentials file (JSON with access_key_id and secret_access_key)", path)
	}
	if err := c.check(); err != nil {
		return nil, fmt.Errorf("%s: %v", path, err)
	}
	return &c, nil
}

// AWSCredentialSource gives the credentials to sign the next request with.
type AWSCredentialSource interface {
	Credentials(ctx context.Context) (*AWSCredentials, error)
}

// staticAWSCredentials is a key read from a file.
type staticAWSCredentials struct{ c *AWSCredentials }

func (s staticAWSCredentials) Credentials(context.Context) (*AWSCredentials, error) { return s.c, nil }

const instanceMetadataAddress = "http://169.254.169.254"

// InstanceRoleCredentials reads the temporary credentials of the role attached to the
// EC2 instance the runner is on, through the instance metadata service (version 2 only).
// There is no long-lived key to store.
type InstanceRoleCredentials struct {
	// Address replaces the metadata service address, for tests.
	Address string
	HTTP    *http.Client

	mu      sync.Mutex
	cached  *AWSCredentials
	expires time.Time
}

func (s *InstanceRoleCredentials) get(ctx context.Context, method, path string, header map[string]string) (string, error) {
	base := s.Address
	if base == "" {
		base = instanceMetadataAddress
	}
	req, err := http.NewRequestWithContext(ctx, method, base+path, nil)
	if err != nil {
		return "", err
	}
	for k, v := range header {
		req.Header.Set(k, v)
	}
	client := s.HTTP
	if client == nil {
		// The metadata service is on the instance itself: no proxy, and a short limit so
		// a runner that is not on EC2 fails quickly.
		client = &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	res, err := client.Do(req)
	if err != nil {
		return "", errors.New("the instance metadata service could not be reached (is the runner on an EC2 instance?)")
	}
	defer res.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(res.Body, 1<<16))
	if res.StatusCode != 200 {
		return "", fmt.Errorf("the instance metadata service answered with status %d", res.StatusCode)
	}
	return strings.TrimSpace(string(data)), nil
}

// Credentials implements AWSCredentialSource.
func (s *InstanceRoleCredentials) Credentials(ctx context.Context) (*AWSCredentials, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cached != nil && time.Until(s.expires) > 5*time.Minute {
		return s.cached, nil
	}
	token, err := s.get(ctx, http.MethodPut, "/latest/api/token", map[string]string{"X-aws-ec2-metadata-token-ttl-seconds": "300"})
	if err != nil {
		return nil, err
	}
	if token == "" || strings.ContainsAny(token, " \t\r\n") {
		return nil, errors.New("the instance metadata service did not return a session token")
	}
	auth := map[string]string{"X-aws-ec2-metadata-token": token}
	role, err := s.get(ctx, http.MethodGet, "/latest/meta-data/iam/security-credentials/", auth)
	if err != nil {
		return nil, fmt.Errorf("no role is attached to this instance: %v", err)
	}
	role = strings.TrimSpace(strings.SplitN(role, "\n", 2)[0])
	if !awsRoleNameRe.MatchString(role) {
		return nil, errors.New("no role is attached to this instance")
	}
	body, err := s.get(ctx, http.MethodGet, "/latest/meta-data/iam/security-credentials/"+role, auth)
	if err != nil {
		return nil, err
	}
	var reply struct {
		Code            string
		AccessKeyId     string
		SecretAccessKey string
		Token           string
		Expiration      time.Time
	}
	if json.Unmarshal([]byte(body), &reply) != nil || (reply.Code != "" && reply.Code != "Success") {
		return nil, errors.New("the instance metadata service did not return credentials for the role")
	}
	c := &AWSCredentials{AccessKeyID: reply.AccessKeyId, SecretAccessKey: reply.SecretAccessKey, SessionToken: reply.Token}
	if err := c.check(); err != nil || c.SessionToken == "" {
		return nil, errors.New("the instance metadata service returned credentials that cannot be used")
	}
	s.cached, s.expires = c, reply.Expiration
	return c, nil
}

func sha256Hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func hmacSHA256(key []byte, msg string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(msg))
	return m.Sum(nil)
}

// awsQueryEscape encodes one query key or value the way Signature Version 4 requires:
// everything but letters, digits and "-_.~" as %XX.
func awsQueryEscape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// signAWSv4 adds the X-Amz-Date, X-Amz-Security-Token and Authorization headers. It
// signs the host, the date, the session token and the content type when there is one.
// The paths this file uses hold only letters, digits, "-" and "/", so the path needs no
// second encoding.
func signAWSv4(req *http.Request, body []byte, creds *AWSCredentials, region, service string, now time.Time) {
	stamp := now.UTC().Format("20060102T150405Z")
	day := stamp[:8]
	req.Header.Set("X-Amz-Date", stamp)
	if creds.SessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", creds.SessionToken)
	}
	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	headers := map[string]string{"host": host, "x-amz-date": stamp}
	if v := req.Header.Get("Content-Type"); v != "" {
		headers["content-type"] = strings.TrimSpace(v)
	}
	if creds.SessionToken != "" {
		headers["x-amz-security-token"] = creds.SessionToken
	}
	names := make([]string, 0, len(headers))
	for k := range headers {
		names = append(names, k)
	}
	sort.Strings(names)
	var canonHeaders strings.Builder
	for _, k := range names {
		canonHeaders.WriteString(k + ":" + headers[k] + "\n")
	}
	signed := strings.Join(names, ";")

	query := req.URL.Query()
	keys := make([]string, 0, len(query))
	for k := range query {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var pairs []string
	for _, k := range keys {
		vals := append([]string(nil), query[k]...)
		sort.Strings(vals)
		for _, v := range vals {
			pairs = append(pairs, awsQueryEscape(k)+"="+awsQueryEscape(v))
		}
	}
	path := req.URL.EscapedPath()
	if path == "" {
		path = "/"
	}
	canonical := strings.Join([]string{req.Method, path, strings.Join(pairs, "&"), canonHeaders.String(), signed, sha256Hex(body)}, "\n")
	scope := day + "/" + region + "/" + service + "/aws4_request"
	toSign := "AWS4-HMAC-SHA256\n" + stamp + "\n" + scope + "\n" + sha256Hex([]byte(canonical))
	key := hmacSHA256(hmacSHA256(hmacSHA256(hmacSHA256([]byte("AWS4"+creds.SecretAccessKey), day), region), service), "aws4_request")
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+creds.AccessKeyID+"/"+scope+
		", SignedHeaders="+signed+", Signature="+hex.EncodeToString(hmacSHA256(key, toSign)))
}

// Route53 adds and removes TXT values in one hosted zone.
//
// The credential needs route53:ListResourceRecordSets and
// route53:ChangeResourceRecordSets on that hosted zone, and route53:GetChange.
type Route53 struct {
	APIBase     string
	Region      string // signing region; empty means us-east-1
	ZoneID      string
	Credentials AWSCredentialSource
	HTTP        *http.Client
	// SyncWait is how long to wait for Route 53 to report the change as applied on all
	// its servers. Zero means two minutes.
	SyncWait time.Duration
	// PollInterval is the pause between checks of the change. Zero means four seconds.
	PollInterval time.Duration

	mu sync.Mutex
}

type r53RecordSet struct {
	Name   string   `xml:"Name"`
	Type   string   `xml:"Type"`
	TTL    int      `xml:"TTL"`
	Values []string `xml:"ResourceRecords>ResourceRecord>Value"`
	// An alias record set has no values of its own; it is never ours to change.
	Alias *struct{} `xml:"AliasTarget,omitempty"`
	// A set with an identifier is one of several under a routing policy.
	SetIdentifier string `xml:"SetIdentifier,omitempty"`
}

type r53Change struct {
	Action string       `xml:"Action"`
	Set    r53RecordSet `xml:"ResourceRecordSet"`
}

type r53ChangeRequest struct {
	XMLName xml.Name    `xml:"ChangeResourceRecordSetsRequest"`
	XMLNS   string      `xml:"xmlns,attr"`
	Comment string      `xml:"ChangeBatch>Comment"`
	Changes []r53Change `xml:"ChangeBatch>Changes>Change"`
}

func (r *Route53) region() string {
	if r.Region == "" {
		return "us-east-1"
	}
	return r.Region
}

// do sends one signed request and returns the reply body.
func (r *Route53) do(ctx context.Context, method, path string, query url.Values, body []byte) ([]byte, error) {
	base := r.APIBase
	if base == "" {
		base = route53Regions[r.region()]
	}
	if base == "" {
		return nil, fmt.Errorf("Route 53 has no address for region %q", r.region())
	}
	creds, err := r.Credentials.Credentials(ctx)
	if err != nil {
		return nil, fmt.Errorf("the AWS credential could not be read: %v", err)
	}
	u := strings.TrimSuffix(base, "/") + "/" + route53APIVersion + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, u, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/xml")
	}
	signAWSv4(req, body, creds, r.region(), "route53", time.Now())
	client := r.HTTP
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("the DNS provider could not be reached: %v", err)
	}
	defer res.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if res.StatusCode != 200 {
		return nil, fmt.Errorf("the DNS provider refused the request: %s", route53Error(res.StatusCode, data))
	}
	return data, nil
}

// route53Error turns an error reply into one line. Route 53 has two shapes of error
// body; both carry a code or a message.
func route53Error(status int, data []byte) string {
	var a struct {
		Code    string `xml:"Error>Code"`
		Message string `xml:"Error>Message"`
	}
	if xml.Unmarshal(data, &a) == nil && a.Code != "" {
		return fmt.Sprintf("%s: %s (status %d)", a.Code, oneLine(a.Message), status)
	}
	var b struct {
		XMLName  xml.Name
		Messages []string `xml:"Messages>Message"`
	}
	if xml.Unmarshal(data, &b) == nil && len(b.Messages) > 0 {
		return fmt.Sprintf("%s: %s (status %d)", b.XMLName.Local, oneLine(strings.Join(b.Messages, "; ")), status)
	}
	return fmt.Sprintf("status %d", status)
}

func oneLine(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 300 {
		s = s[:300]
	}
	return s
}

// route53Name undoes the octal escapes Route 53 puts in names (for example \052 for
// "*") and returns the name in lower case without the trailing dot.
func route53Name(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return strings.TrimSuffix(strings.ToLower(b.String()), ".")
}

// current reads the TXT record set at fqdn, or nil when there is none.
func (r *Route53) current(ctx context.Context, fqdn string) (*r53RecordSet, error) {
	data, err := r.do(ctx, http.MethodGet, "/hostedzone/"+r.ZoneID+"/rrset",
		url.Values{"name": {fqdn + "."}, "type": {"TXT"}, "maxitems": {"1"}}, nil)
	if err != nil {
		return nil, err
	}
	var reply struct {
		Sets []r53RecordSet `xml:"ResourceRecordSets>ResourceRecordSet"`
	}
	if err := xml.Unmarshal(data, &reply); err != nil {
		return nil, errors.New("the DNS provider's list of records could not be read")
	}
	// The list starts at the first record at or after the name asked for, so the first
	// entry is ours only when its name and type match.
	if len(reply.Sets) == 0 || reply.Sets[0].Type != "TXT" || route53Name(reply.Sets[0].Name) != strings.ToLower(fqdn) {
		return nil, nil
	}
	set := reply.Sets[0]
	if set.Alias != nil || set.SetIdentifier != "" {
		return nil, fmt.Errorf("%s is an alias or routing-policy record in Route 53; the runner does not change those", fqdn)
	}
	return &set, nil
}

// change sends one change and waits until Route 53 reports it applied everywhere.
func (r *Route53) change(ctx context.Context, action string, set r53RecordSet) error {
	body, err := xml.Marshal(r53ChangeRequest{XMLNS: "https://route53.amazonaws.com/doc/" + route53APIVersion + "/",
		Comment: "QuarkShield certificate validation", Changes: []r53Change{{Action: action, Set: set}}})
	if err != nil {
		return err
	}
	data, err := r.do(ctx, http.MethodPost, "/hostedzone/"+r.ZoneID+"/rrset/", nil, append([]byte(xml.Header), body...))
	if err != nil {
		return err
	}
	var reply struct {
		ID     string `xml:"ChangeInfo>Id"`
		Status string `xml:"ChangeInfo>Status"`
	}
	if xml.Unmarshal(data, &reply) != nil || reply.ID == "" {
		return errors.New("the DNS provider did not return the change's ID")
	}
	id := strings.TrimPrefix(reply.ID, "/change/")
	if !route53ChangeR.MatchString(id) {
		return errors.New("the DNS provider returned a change ID that is not in the expected form")
	}
	wait, pause := r.SyncWait, r.PollInterval
	if wait <= 0 {
		wait = 2 * time.Minute
	}
	if pause <= 0 {
		pause = 4 * time.Second
	}
	deadline := time.Now().Add(wait)
	for reply.Status != "INSYNC" {
		if !time.Now().Before(deadline) {
			return fmt.Errorf("Route 53 accepted the change but did not report it applied within %s", wait)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(pause):
		}
		data, err := r.do(ctx, http.MethodGet, "/change/"+id, nil, nil)
		if err != nil {
			return err
		}
		reply.Status = ""
		if xml.Unmarshal(data, &reply) != nil || reply.Status == "" {
			return errors.New("the DNS provider's answer about the change could not be read")
		}
	}
	return nil
}

func quoteTXT(value string) string { return `"` + value + `"` }

// Present implements DNSSolver. Values already at the name are kept.
func (r *Route53) Present(ctx context.Context, fqdn, value string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	set, err := r.current(ctx, fqdn)
	if err != nil {
		return err
	}
	next := r53RecordSet{Name: fqdn + ".", Type: "TXT", TTL: 60}
	if set != nil {
		for _, v := range set.Values {
			if v == quoteTXT(value) {
				return nil // already there, for example after a run that was cut short
			}
		}
		next.Values = append(next.Values, set.Values...)
		next.TTL = set.TTL // the record set is shared; its TTL stays as it was
	}
	next.Values = append(next.Values, quoteTXT(value))
	return r.change(ctx, "UPSERT", next)
}

// CleanUp implements DNSSolver. It removes only this value; when it was the last one the
// record set is deleted, otherwise the others are written back.
func (r *Route53) CleanUp(ctx context.Context, fqdn, value string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	set, err := r.current(ctx, fqdn)
	if err != nil || set == nil {
		return err
	}
	var rest []string
	found := false
	for _, v := range set.Values {
		if v == quoteTXT(value) {
			found = true
		} else {
			rest = append(rest, v)
		}
	}
	if !found {
		return nil
	}
	if len(rest) == 0 {
		// A delete must name the record set exactly as it is now.
		return r.change(ctx, "DELETE", r53RecordSet{Name: fqdn + ".", Type: "TXT", TTL: set.TTL, Values: set.Values})
	}
	return r.change(ctx, "UPSERT", r53RecordSet{Name: fqdn + ".", Type: "TXT", TTL: set.TTL, Values: rest})
}
