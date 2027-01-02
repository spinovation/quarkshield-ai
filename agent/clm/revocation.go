package clm

// Revocation of a certificate.
//
// A revocation cannot be undone, so it is never part of a grant and never something the
// console can order. The approver signs one order for one certificate. The runner checks
// that order against the pinned approver key, checks that the certificate it was handed
// is the one the order names, and only then asks the certificate authority to revoke it.
//
// The helper keeps a list of the certificates the approver has ordered revoked, so that
// a failed renewal does not put a revoked certificate back in service.

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// RevocationType is the body type of a revocation order.
const RevocationType = "quarkshield.clm.revocation"

// MaxRevocationLifetime is the longest a revocation order may wait to be carried out.
const MaxRevocationLifetime = 30 * 24 * time.Hour

// RevocationReasons are the reasons an order may give, with the code the certificate
// authority is sent (RFC 5280, section 5.3.1).
var RevocationReasons = map[string]int{
	"unspecified":            0,
	"key_compromise":         1,
	"superseded":             4,
	"cessation_of_operation": 5,
}

var serialRe = regexp.MustCompile(`^[0-9a-f]{1,40}$`)

// Revocation is the approver's order to revoke one certificate.
type Revocation struct {
	OrderID           string
	Tenant            string
	BindingID         string
	FingerprintSHA256 string // of the certificate, hex
	Serial            string // hex, lowercase, no leading zeros
	Reason            string
	CA                GrantCA // BackupConnector is not used
	// RevokeInUse must be true to revoke the certificate the service presents today.
	// Doing so takes the service out until a new certificate is installed.
	RevokeInUse bool
	IssuedAt    time.Time
	ExpiresAt   time.Time

	BodySHA256 string
}

// Body returns the canonical bytes to sign.
func (r *Revocation) Body() ([]byte, error) {
	return Canonical(map[string]interface{}{
		"type": RevocationType, "order_id": r.OrderID, "tenant": r.Tenant, "binding_id": r.BindingID,
		"fingerprint_sha256": r.FingerprintSHA256, "serial": r.Serial, "reason": r.Reason,
		"ca":            map[string]interface{}{"connector": r.CA.Connector, "directory_url": r.CA.DirectoryURL},
		"revoke_in_use": r.RevokeInUse,
		"issued_at":     r.IssuedAt.UTC().Format("2006-01-02T15:04:05Z"),
		"expires_at":    r.ExpiresAt.UTC().Format("2006-01-02T15:04:05Z"),
	})
}

// ParseRevocation validates a revocation order. The body must already be verified as signed.
func ParseRevocation(body []byte) (*Revocation, error) {
	obj, err := ParseCanonical(body)
	if err != nil {
		return nil, err
	}
	f, err := objectAt("revocation", obj, "type", "order_id", "tenant", "binding_id", "fingerprint_sha256", "serial", "reason", "ca", "revoke_in_use", "issued_at", "expires_at")
	if err != nil {
		return nil, err
	}
	r := &Revocation{BodySHA256: SHA256Hex(body)}
	if _, err = f.oneOf("type", RevocationType); err != nil {
		return nil, err
	}
	if r.OrderID, err = f.str("order_id", idRe); err != nil {
		return nil, err
	}
	if r.Tenant, err = f.str("tenant", tenantRe); err != nil {
		return nil, err
	}
	if r.BindingID, err = f.str("binding_id", idRe); err != nil {
		return nil, err
	}
	if r.FingerprintSHA256, err = f.str("fingerprint_sha256", hex64Re); err != nil {
		return nil, err
	}
	if r.Serial, err = f.str("serial", serialRe); err != nil {
		return nil, err
	}
	if len(r.Serial) > 1 && r.Serial[0] == '0' {
		return nil, errors.New("revocation.serial must not start with a zero")
	}
	reasons := make([]string, 0, len(RevocationReasons))
	for k := range RevocationReasons {
		reasons = append(reasons, k)
	}
	sort.Strings(reasons)
	if r.Reason, err = f.oneOf("reason", reasons...); err != nil {
		return nil, err
	}
	ca, err := objectAt("revocation.ca", f.m["ca"], "connector", "directory_url")
	if err != nil {
		return nil, err
	}
	if r.CA.Connector, err = ca.str("connector", idRe); err != nil {
		return nil, err
	}
	if r.CA.DirectoryURL, err = ca.str("directory_url", urlRe); err != nil {
		return nil, err
	}
	if r.RevokeInUse, err = f.boolean("revoke_in_use"); err != nil {
		return nil, err
	}
	if r.IssuedAt, err = parseTime(f, "issued_at"); err != nil {
		return nil, err
	}
	if r.ExpiresAt, err = parseTime(f, "expires_at"); err != nil {
		return nil, err
	}
	if !r.ExpiresAt.After(r.IssuedAt) {
		return nil, errors.New("revocation.expires_at must be after issued_at")
	}
	if r.ExpiresAt.Sub(r.IssuedAt) > MaxRevocationLifetime {
		return nil, errors.New("a revocation order may wait at most 30 days")
	}
	return r, nil
}

// VerifyRevocation checks the signature with the pinned approver key, then the rules.
func VerifyRevocation(s Signed, approver ed25519.PublicKey) (*Revocation, error) {
	body, err := s.Verify(approver)
	if err != nil {
		return nil, err
	}
	return ParseRevocation(body)
}

// CheckTime refuses an order that is not yet valid or has run out. A clock that is a
// few minutes off is allowed for.
func (r *Revocation) CheckTime(now time.Time) error {
	if r.IssuedAt.After(now.Add(5 * time.Minute)) {
		return errors.New("the revocation order is dated in the future")
	}
	if !r.ExpiresAt.After(now) {
		return errors.New("the revocation order has expired")
	}
	return nil
}

// CertSerialHex is a certificate's serial number as the order writes it.
func CertSerialHex(n *big.Int) string {
	if n == nil {
		return ""
	}
	return strings.ToLower(n.Text(16))
}

// CheckCertificate confirms that certPEM is the certificate the order names.
func (r *Revocation) CheckCertificate(certPEM string) error {
	cert, err := firstCertificate(certPEM)
	if err != nil {
		return err
	}
	if fingerprintOf(cert) != r.FingerprintSHA256 {
		return errors.New("the certificate is not the one the revocation order names")
	}
	if CertSerialHex(cert.SerialNumber) != r.Serial {
		return errors.New("the certificate's serial number is not the one the revocation order names")
	}
	return nil
}

// CheckRevocationForRunner decides whether this runner may carry out an order. The
// runner must hold a grant, verified earlier, for the same tenant and binding, and that
// grant must name it. The certificate must be the one the order names.
func CheckRevocationForRunner(r *Revocation, g *Grant, tenant, keySHA256, certPEM string, now time.Time) error {
	if r.Tenant != tenant {
		return errors.New("the revocation order is for a different tenant")
	}
	if g == nil || g.BindingID != r.BindingID {
		return errors.New("this device has no grant for the binding")
	}
	if err := g.AuthorizesDevice(tenant, "runner", keySHA256); err != nil {
		return err
	}
	if err := r.CheckTime(now); err != nil {
		return err
	}
	return r.CheckCertificate(certPEM)
}

// RevokeResult says what the certificate authority answered.
type RevokeResult struct {
	// AlreadyRevoked is true when the authority said the certificate was revoked before
	// this request.
	AlreadyRevoked bool
}

// Revoke is the runner's part: it asks the certificate authority the order names to
// revoke the certificate. Call CheckRevocationForRunner first.
func Revoke(ctx context.Context, dir string, r *Revocation, certPEM string) (*RevokeResult, error) {
	if err := r.CheckCertificate(certPEM); err != nil {
		return nil, stepFail("certificate_not_as_ordered", "%v", err)
	}
	cert, err := firstCertificate(certPEM)
	if err != nil {
		return nil, stepFail("certificate_not_as_ordered", "%v", err)
	}
	cfg, err := LoadRunnerConfig(filepath.Join(dir, "runner.json"))
	if err != nil {
		return nil, stepFail("runner_not_configured", "the runner's configuration could not be used: %v", err)
	}
	conn, ok := cfg.Connectors[r.CA.Connector]
	if !ok {
		return nil, stepFail("connector_unknown", "the order names the connector %q, which this runner does not have", r.CA.Connector)
	}
	if conn.DirectoryURL != r.CA.DirectoryURL {
		return nil, stepFail("connector_mismatch", "the order names %s for connector %q, but this runner has %s", r.CA.DirectoryURL, r.CA.Connector, conn.DirectoryURL)
	}
	if conn.Type != "" && conn.Type != "acme" {
		return nil, stepFail("revocation_not_supported", "connector %q is a private CA, and this build revokes only at ACME certificate authorities; revoke the certificate at the CA itself", r.CA.Connector)
	}
	if !conn.TermsAgreed {
		return nil, stepFail("terms_not_accepted", "connector %q has terms_agreed set to false in the runner's configuration", r.CA.Connector)
	}
	// Only the account that ordered a certificate may revoke it this way. A runner that
	// never ordered from this CA has no such account, and none is created for the purpose.
	if _, err := os.Stat(filepath.Join(dir, "acme", r.CA.Connector+".account.key")); err != nil {
		return nil, stepFail("no_account", "this runner has no account at connector %q, so it did not order this certificate and cannot revoke it", r.CA.Connector)
	}
	account, err := loadAccountKey(dir, r.CA.Connector)
	if err != nil {
		return nil, &StepError{Code: "account_key", Message: err.Error(), Retry: true}
	}
	httpClient, err := conn.HTTPClientFor()
	if err != nil {
		return nil, stepFail("runner_not_configured", "%v", err)
	}
	client := &ACMEClient{DirectoryURL: conn.DirectoryURL, AccountKey: account, HTTP: httpClient, Contact: conn.ContactEmail, TermsAgreed: true}
	already, err := client.Revoke(ctx, cert, RevocationReasons[r.Reason])
	if err != nil {
		var ae *ACMEError
		if errors.As(err, &ae) {
			return nil, &StepError{Code: ae.Code(), Message: ae.Error(), Retry: ae.Temporary(), RetryAfter: ae.RetryAfter}
		}
		return nil, stepFail("revocation_failed", "%v", err)
	}
	return &RevokeResult{AlreadyRevoked: already}, nil
}

// ---- The helper's list of revoked certificates -----------------------------------------

// The helper keeps two lists of certificates per binding that must never be put back
// in service: "revoked" (the approver ordered them revoked) and "compromised" (an
// emergency order said their key may be known to someone else).
func markedPath(dir, list, bindingID string) string {
	return filepath.Join(dir, list, bindingID+".json")
}

// SaveRevoked records the certificates of one binding that the approver has ordered
// revoked. The list only grows: an order that the server stops sending is not forgotten.
func SaveRevoked(dir, bindingID string, fingerprints []string) error {
	return saveMarked(dir, "revoked", bindingID, fingerprints)
}

// LoadRevoked returns the recorded fingerprints of a binding. A missing or damaged file
// gives an empty list.
func LoadRevoked(dir, bindingID string) []string { return loadMarked(dir, "revoked", bindingID) }

func saveMarked(dir, list, bindingID string, fingerprints []string) error {
	if !idRe.MatchString(bindingID) {
		return errors.New("not a binding id")
	}
	seen := map[string]bool{}
	for _, f := range loadMarked(dir, list, bindingID) {
		seen[f] = true
	}
	before := len(seen)
	for _, f := range fingerprints {
		if hex64Re.MatchString(f) {
			seen[f] = true
		}
	}
	if len(seen) == before {
		return nil
	}
	all := make([]string, 0, len(seen))
	for f := range seen {
		all = append(all, f)
	}
	sort.Strings(all)
	data, err := json.Marshal(all)
	if err != nil {
		return err
	}
	path := markedPath(dir, list, bindingID)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return replaceFile(path, data, 0o600)
}

func loadMarked(dir, list, bindingID string) []string {
	if !idRe.MatchString(bindingID) {
		return nil
	}
	data, err := os.ReadFile(markedPath(dir, list, bindingID))
	if err != nil {
		return nil
	}
	var all []string
	if json.Unmarshal(data, &all) != nil {
		return nil
	}
	return all
}

// isRevoked reports whether the approver ordered this certificate of the binding revoked.
func isRevoked(dir, bindingID, fingerprint string) bool {
	return isMarked(dir, "revoked", bindingID, fingerprint)
}

// isCompromised reports whether an emergency order said the key of this certificate may
// be known to someone else.
func isCompromised(dir, bindingID, fingerprint string) bool {
	return isMarked(dir, "compromised", bindingID, fingerprint)
}

func isMarked(dir, list, bindingID, fingerprint string) bool {
	for _, f := range loadMarked(dir, list, bindingID) {
		if f == fingerprint {
			return true
		}
	}
	return false
}

// DescribeRevocation is the text the approver reads before signing.
func DescribeRevocation(r *Revocation) string {
	inUse := "no"
	if r.RevokeInUse {
		inUse = "YES: the service will present a revoked certificate until a new one is installed"
	}
	return fmt.Sprintf(`  Order            %s
  Tenant           %s
  Binding          %s
  Certificate      fingerprint %s
                   serial %s
  Reason           %s
  Revoked at       %s (%s)
  Even if in use   %s
  Valid until      %s
`, r.OrderID, r.Tenant, r.BindingID, r.FingerprintSHA256, r.Serial, r.Reason,
		r.CA.Connector, r.CA.DirectoryURL, inUse, r.ExpiresAt.Format(time.RFC3339))
}

// NewRevocationID makes an order id.
func NewRevocationID() string {
	raw := make([]byte, 10)
	if _, err := rand.Read(raw); err != nil {
		panic(err)
	}
	return "rev_" + hex.EncodeToString(raw)
}

// DescribeCertificate reads the first certificate of a PEM text and returns what a
// revocation order needs, with a one-line summary for the approver to read.
func DescribeCertificate(certPEM string) (fingerprint, serial, summary string, err error) {
	cert, err := firstCertificate(certPEM)
	if err != nil {
		return "", "", "", err
	}
	if cert.IsCA {
		return "", "", "", errors.New("this is a CA certificate; a revocation order is for a service's certificate")
	}
	names := strings.Join(cert.DNSNames, ", ")
	if names == "" {
		names = cert.Subject.CommonName
	}
	summary = fmt.Sprintf("Certificate for %s, valid until %s, issued by %s", names, cert.NotAfter.UTC().Format("2006-01-02"), cert.Issuer.CommonName)
	return fingerprintOf(cert), CertSerialHex(cert.SerialNumber), summary, nil
}
