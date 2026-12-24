package clm

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
)

// A signed object is a JSON envelope around the exact bytes that were signed:
//
//	{ "type": "quarkshield.clm.signed", "alg": "Ed25519",
//	  "key_id": "<SHA-256 of the public key, hex>",
//	  "body": "<base64 of the signed bytes>", "signature": "<base64>" }
//
// The signature covers a fixed context line followed by the body bytes, so a
// signature made here can never be mistaken for one made for another purpose.
const (
	SignedType    = "quarkshield.clm.signed"
	SignedAlg     = "Ed25519"
	signedContext = "QuarkShield CLM signed object v1\n"
)

// Signed is the envelope.
type Signed struct {
	Type      string `json:"type"`
	Alg       string `json:"alg"`
	KeyID     string `json:"key_id"`
	Body      string `json:"body"`
	Signature string `json:"signature"`
}

var b64 = base64.StdEncoding.Strict()

// KeyID is the hex SHA-256 of the raw public key.
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])
}

// SHA256Hex is the hex SHA-256 of data.
func SHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// ParsePublicKey reads a base64 Ed25519 public key.
func ParsePublicKey(s string) (ed25519.PublicKey, error) {
	raw, err := b64.DecodeString(s)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("not a base64 Ed25519 public key")
	}
	return ed25519.PublicKey(raw), nil
}

// EncodePublicKey is the base64 form of a public key.
func EncodePublicKey(pub ed25519.PublicKey) string { return b64.EncodeToString(pub) }

// Sign wraps body in a signed envelope.
func Sign(priv ed25519.PrivateKey, body []byte) Signed {
	sig := ed25519.Sign(priv, append([]byte(signedContext), body...))
	return Signed{
		Type:      SignedType,
		Alg:       SignedAlg,
		KeyID:     KeyID(priv.Public().(ed25519.PublicKey)),
		Body:      b64.EncodeToString(body),
		Signature: b64.EncodeToString(sig),
	}
}

// JSON returns the envelope as indented JSON.
func (s Signed) JSON() []byte {
	out, _ := json.MarshalIndent(s, "", "  ")
	return append(out, '\n')
}

// ParseSigned reads an envelope. It checks the shape only; call Verify for the signature.
func ParseSigned(data []byte) (Signed, error) {
	v, err := DecodeStrict(data)
	if err != nil {
		return Signed{}, err
	}
	f, err := objectAt("signed object", v, "type", "alg", "key_id", "body", "signature")
	if err != nil {
		return Signed{}, err
	}
	var s Signed
	if s.Type, err = f.oneOf("type", SignedType); err != nil {
		return Signed{}, err
	}
	if s.Alg, err = f.oneOf("alg", SignedAlg); err != nil {
		return Signed{}, err
	}
	if s.KeyID, err = f.str("key_id", hex64Re); err != nil {
		return Signed{}, err
	}
	if s.Body, err = f.str("body", nil); err != nil {
		return Signed{}, err
	}
	if s.Signature, err = f.str("signature", nil); err != nil {
		return Signed{}, err
	}
	return s, nil
}

// Verify checks the signature against pub and returns the signed bytes.
func (s Signed) Verify(pub ed25519.PublicKey) ([]byte, error) {
	if s.Type != SignedType || s.Alg != SignedAlg {
		return nil, errors.New("not a QuarkShield CLM signed object")
	}
	if len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("invalid public key")
	}
	if s.KeyID != KeyID(pub) {
		return nil, fmt.Errorf("signed by a different key (%s)", short(s.KeyID))
	}
	body, err := b64.DecodeString(s.Body)
	if err != nil || len(body) == 0 || len(body) > MaxBodyBytes {
		return nil, errors.New("body is not valid base64")
	}
	sig, err := b64.DecodeString(s.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, errors.New("signature is not valid base64")
	}
	if !ed25519.Verify(pub, append([]byte(signedContext), body...), sig) {
		return nil, errors.New("signature does not match")
	}
	return body, nil
}

func short(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}
