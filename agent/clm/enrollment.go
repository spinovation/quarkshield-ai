package clm

import (
	"crypto/ed25519"
	"errors"
	"time"
)

// Enrollment binds a device public key to a host. The approver signs it.
type Enrollment struct {
	Tenant          string
	Role            string // helper | runner
	Host            string
	DevicePublicKey string // base64 Ed25519
	DeviceKeySHA256 string
	KeyProtection   string // software | tpm | pkcs11
	IssuedAt        time.Time
	BodySHA256      string
}

// Body returns the canonical bytes to sign.
func (e *Enrollment) Body() ([]byte, error) {
	return Canonical(map[string]interface{}{
		"type": EnrollmentType, "tenant": e.Tenant, "role": e.Role, "host": e.Host,
		"device_public_key": e.DevicePublicKey, "device_key_sha256": e.DeviceKeySHA256,
		"key_protection": e.KeyProtection, "issued_at": e.IssuedAt.UTC().Format("2006-01-02T15:04:05Z"),
	})
}

// ParseEnrollment validates an enrollment body. The body must already be verified as signed.
func ParseEnrollment(body []byte) (*Enrollment, error) {
	obj, err := ParseCanonical(body)
	if err != nil {
		return nil, err
	}
	f, err := objectAt("enrollment", obj, "type", "tenant", "role", "host", "device_public_key", "device_key_sha256", "key_protection", "issued_at")
	if err != nil {
		return nil, err
	}
	e := &Enrollment{BodySHA256: SHA256Hex(body)}
	if _, err = f.oneOf("type", EnrollmentType); err != nil {
		return nil, err
	}
	if e.Tenant, err = f.str("tenant", tenantRe); err != nil {
		return nil, err
	}
	if e.Role, err = f.oneOf("role", "helper", "runner"); err != nil {
		return nil, err
	}
	if e.Host, err = f.str("host", hostRe); err != nil {
		return nil, err
	}
	if e.DevicePublicKey, err = f.str("device_public_key", nil); err != nil {
		return nil, err
	}
	pub, err := ParsePublicKey(e.DevicePublicKey)
	if err != nil {
		return nil, errors.New("enrollment.device_public_key is not a base64 Ed25519 public key")
	}
	if e.DeviceKeySHA256, err = f.str("device_key_sha256", hex64Re); err != nil {
		return nil, err
	}
	if e.DeviceKeySHA256 != KeyID(pub) {
		return nil, errors.New("enrollment.device_key_sha256 does not match the device public key")
	}
	if e.KeyProtection, err = f.oneOf("key_protection", "software", "tpm", "pkcs11"); err != nil {
		return nil, err
	}
	if e.IssuedAt, err = parseTime(f, "issued_at"); err != nil {
		return nil, err
	}
	return e, nil
}

// VerifyEnrollment checks the signature with the pinned approver key, then the rules.
func VerifyEnrollment(s Signed, approver ed25519.PublicKey) (*Enrollment, error) {
	body, err := s.Verify(approver)
	if err != nil {
		return nil, err
	}
	return ParseEnrollment(body)
}

// ApproverKey is the approver's own statement of its public key for one tenant. It is
// signed with that same key, which proves whoever registers it holds the private key.
type ApproverKey struct {
	Tenant    string
	PublicKey string
	Label     string
	CreatedAt time.Time
}

// Body returns the canonical bytes to sign.
func (a *ApproverKey) Body() ([]byte, error) {
	return Canonical(map[string]interface{}{
		"type": ApproverKeyType, "tenant": a.Tenant, "public_key": a.PublicKey, "label": a.Label,
		"created_at": a.CreatedAt.UTC().Format("2006-01-02T15:04:05Z"),
	})
}

// VerifyApproverKey reads a self-signed approver key statement.
func VerifyApproverKey(s Signed) (*ApproverKey, ed25519.PublicKey, error) {
	raw, err := b64.DecodeString(s.Body)
	if err != nil || len(raw) == 0 || len(raw) > MaxBodyBytes {
		return nil, nil, errors.New("body is not valid base64")
	}
	obj, err := ParseCanonical(raw)
	if err != nil {
		return nil, nil, err
	}
	f, err := objectAt("approver key", obj, "type", "tenant", "public_key", "label", "created_at")
	if err != nil {
		return nil, nil, err
	}
	a := &ApproverKey{}
	if _, err = f.oneOf("type", ApproverKeyType); err != nil {
		return nil, nil, err
	}
	if a.Tenant, err = f.str("tenant", tenantRe); err != nil {
		return nil, nil, err
	}
	if a.PublicKey, err = f.str("public_key", nil); err != nil {
		return nil, nil, err
	}
	if a.Label, err = f.str("label", labelRe); err != nil {
		return nil, nil, err
	}
	if a.CreatedAt, err = parseTime(f, "created_at"); err != nil {
		return nil, nil, err
	}
	pub, err := ParsePublicKey(a.PublicKey)
	if err != nil {
		return nil, nil, errors.New("approver key.public_key is not a base64 Ed25519 public key")
	}
	if _, err := s.Verify(pub); err != nil {
		return nil, nil, err
	}
	return a, pub, nil
}
