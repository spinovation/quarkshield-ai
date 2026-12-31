package clm

// Emergency rotation.
//
// When a private key may be known to someone else, or a certificate authority is about
// to revoke many certificates, the certificates of the affected bindings are replaced at
// once. That skips two things a normal renewal respects: the maintenance windows of the
// grant, and the number of orders a week the grant allows. Skipping them is the
// approver's decision, so the approver signs an order for it. The console cannot.
//
// An emergency order widens nothing else. Each job still runs under the binding's own
// grant: the same names, the same key rules, the same reload action, the same check of
// what the service presents afterwards. The order names each binding together with the
// grant it was signed against, so it cannot be used with a later or an earlier grant.
//
// With the reason key_compromise the helper never puts the old certificate back: if the
// new one cannot be put in service, the job stops and a person decides.

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

// EmergencyType is the body type of an emergency rotation order.
const EmergencyType = "quarkshield.clm.emergency_rotation"

// MaxEmergencyLifetime is the longest an emergency order may stay usable.
const MaxEmergencyLifetime = 7 * 24 * time.Hour

// MaxEmergencyBindings is how many bindings one order may name.
const MaxEmergencyBindings = 50

// Emergency reasons. With key_compromise the old certificate is never put back.
const (
	EmergencyCAIncident    = "ca_incident"
	EmergencyKeyCompromise = "key_compromise"
)

// EmergencyReasons are the reasons an order may give.
var EmergencyReasons = []string{EmergencyCAIncident, EmergencyKeyCompromise}

// EmergencyBinding names one binding and the grant the order was signed against.
type EmergencyBinding struct {
	BindingID    string
	GrantID      string
	GrantVersion int
}

// Emergency is the approver's order to replace the certificates of some bindings now.
type Emergency struct {
	OrderID string
	Tenant  string
	Reason  string
	// UseBackupCA orders from the backup connector each grant names instead of its
	// usual one. Every grant in the order must name one.
	UseBackupCA bool
	Bindings    []EmergencyBinding
	IssuedAt    time.Time
	ExpiresAt   time.Time

	BodySHA256 string
}

// Body returns the canonical bytes to sign.
func (e *Emergency) Body() ([]byte, error) {
	list := make([]interface{}, 0, len(e.Bindings))
	for _, b := range e.Bindings {
		list = append(list, map[string]interface{}{"binding_id": b.BindingID, "grant_id": b.GrantID, "grant_version": b.GrantVersion})
	}
	return Canonical(map[string]interface{}{
		"type": EmergencyType, "order_id": e.OrderID, "tenant": e.Tenant, "reason": e.Reason,
		"use_backup_ca": e.UseBackupCA, "bindings": list,
		"issued_at":  e.IssuedAt.UTC().Format("2006-01-02T15:04:05Z"),
		"expires_at": e.ExpiresAt.UTC().Format("2006-01-02T15:04:05Z"),
	})
}

// ParseEmergency validates an emergency order. The body must already be verified as signed.
func ParseEmergency(body []byte) (*Emergency, error) {
	obj, err := ParseCanonical(body)
	if err != nil {
		return nil, err
	}
	f, err := objectAt("emergency", obj, "type", "order_id", "tenant", "reason", "use_backup_ca", "bindings", "issued_at", "expires_at")
	if err != nil {
		return nil, err
	}
	e := &Emergency{BodySHA256: SHA256Hex(body)}
	if _, err = f.oneOf("type", EmergencyType); err != nil {
		return nil, err
	}
	if e.OrderID, err = f.str("order_id", idRe); err != nil {
		return nil, err
	}
	if e.Tenant, err = f.str("tenant", tenantRe); err != nil {
		return nil, err
	}
	if e.Reason, err = f.oneOf("reason", EmergencyReasons...); err != nil {
		return nil, err
	}
	if e.UseBackupCA, err = f.boolean("use_backup_ca"); err != nil {
		return nil, err
	}
	raw, err := f.list("bindings", 1, MaxEmergencyBindings)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for i, v := range raw {
		b, err := objectAt(fmt.Sprintf("emergency.bindings[%d]", i), v, "binding_id", "grant_id", "grant_version")
		if err != nil {
			return nil, err
		}
		var eb EmergencyBinding
		if eb.BindingID, err = b.str("binding_id", idRe); err != nil {
			return nil, err
		}
		if eb.GrantID, err = b.str("grant_id", idRe); err != nil {
			return nil, err
		}
		if eb.GrantVersion, err = b.integer("grant_version", 1, 999999999); err != nil {
			return nil, err
		}
		if seen[eb.BindingID] {
			return nil, errors.New("emergency.bindings must name each binding once")
		}
		seen[eb.BindingID] = true
		e.Bindings = append(e.Bindings, eb)
	}
	if e.IssuedAt, err = parseTime(f, "issued_at"); err != nil {
		return nil, err
	}
	if e.ExpiresAt, err = parseTime(f, "expires_at"); err != nil {
		return nil, err
	}
	if !e.ExpiresAt.After(e.IssuedAt) {
		return nil, errors.New("emergency.expires_at must be after issued_at")
	}
	if e.ExpiresAt.Sub(e.IssuedAt) > MaxEmergencyLifetime {
		return nil, errors.New("an emergency order may stay usable at most 7 days")
	}
	return e, nil
}

// VerifyEmergency checks the signature with the pinned approver key, then the rules.
func VerifyEmergency(s Signed, approver ed25519.PublicKey) (*Emergency, error) {
	body, err := s.Verify(approver)
	if err != nil {
		return nil, err
	}
	return ParseEmergency(body)
}

// CheckTime refuses an order that is not yet valid or has run out. A clock that is a
// few minutes off is allowed for.
func (e *Emergency) CheckTime(now time.Time) error {
	if e.IssuedAt.After(now.Add(5 * time.Minute)) {
		return errors.New("the emergency order is dated in the future")
	}
	if !e.ExpiresAt.After(now) {
		return errors.New("the emergency order has expired")
	}
	return nil
}

// Authorizes says whether this order covers a job under a grant. The order must name
// the job's binding with exactly the grant the device has on record.
//
// The order's end date stops a job from starting or from switching certificates. Once a
// helper has switched, checking and tidying up must still be possible, so the VERIFY and
// CLEANUP steps are not held to it.
func (e *Emergency) Authorizes(j *Job, g *Grant, now time.Time) error {
	if e.Tenant != g.Tenant {
		return fmt.Errorf("the emergency order is for tenant %q, and the grant is for %q", e.Tenant, g.Tenant)
	}
	if g.Kind != KindCertificate {
		return errors.New("an emergency order replaces certificates, and this grant is a key exchange grant")
	}
	var named *EmergencyBinding
	for i := range e.Bindings {
		if e.Bindings[i].BindingID == j.BindingID {
			named = &e.Bindings[i]
		}
	}
	if named == nil {
		return errors.New("the emergency order does not name this binding")
	}
	if named.GrantID != g.GrantID || named.GrantVersion != g.Version {
		return fmt.Errorf("the emergency order was signed against grant %s version %d, but %s version %d is on record", named.GrantID, named.GrantVersion, g.GrantID, g.Version)
	}
	if e.UseBackupCA && g.CA.BackupConnector == "" {
		return errors.New("the emergency order asks for the backup certificate authority, and the grant names none")
	}
	if e.IssuedAt.After(now.Add(5 * time.Minute)) {
		return errors.New("the emergency order is dated in the future")
	}
	if j.Step != "VERIFY" && j.Step != "CLEANUP" && !e.ExpiresAt.After(now) {
		return errors.New("the emergency order has expired")
	}
	return nil
}

// NewEmergencyID makes an order id.
func NewEmergencyID() string {
	raw := make([]byte, 10)
	if _, err := rand.Read(raw); err != nil {
		panic(err)
	}
	return "emg_" + hex.EncodeToString(raw)
}

// DescribeEmergency is the text the approver reads before signing. Each line of names
// comes from the grant of that binding.
func DescribeEmergency(e *Emergency, grants []*Grant) string {
	var b strings.Builder
	fmt.Fprintf(&b, "  Order        %s\n  Tenant       %s\n  Reason       %s\n", e.OrderID, e.Tenant, e.Reason)
	if e.Reason == EmergencyKeyCompromise {
		b.WriteString("               The old certificate is never put back. If the new one cannot be put\n               in service, the job stops and a person decides.\n")
	}
	b.WriteString("  Skips        the maintenance windows and the weekly order limit of each grant\n")
	fmt.Fprintf(&b, "  Valid until  %s\n  Bindings     %d\n", e.ExpiresAt.Format(time.RFC3339), len(e.Bindings))
	for _, g := range grants {
		ca := g.CA.Connector
		if e.UseBackupCA {
			ca = g.CA.BackupConnector + " (the backup; usually " + g.CA.Connector + ")"
		}
		fmt.Fprintf(&b, "    %s  grant %s v%d\n      names  %s\n      from   %s\n", g.BindingID, g.GrantID, g.Version, strings.Join(g.Names, ", "), ca)
	}
	return b.String()
}
