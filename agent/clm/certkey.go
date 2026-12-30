package clm

// Certificate keys, signing requests and the checks on an issued certificate.
//
// The private key of a certificate is created on the helper and never leaves it. The
// runner sees only the signing request, and checks it against the grant before it
// spends an order on it. The helper checks what comes back against its own key and the
// grant before it will use it. Neither device takes the server's word for anything.

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// A crypto profile names the key a certificate gets. The names come from the design
// (section 9.2) and are written into the grant by the approver.
const (
	ProfilePublicDefault = "public-default"    // ECDSA P-256
	ProfilePublicP384    = "public-p384"       // ECDSA P-384
	ProfilePublicRSA     = "public-rsa-compat" // RSA 3072
	ProfilePrivatePQC    = "private-pqc"       // ML-DSA-65, private CA only
	ProfilePrivateCNSA2  = "private-cnsa2"     // ML-DSA-87, private CA only
)

const rsaCompatBits = 3072

// CheckProfile says whether this build can create a key for the profile. There is no
// fallback: a profile this build cannot honor fails the job with the reason.
func CheckProfile(profile string) error {
	switch profile {
	case ProfilePublicDefault, ProfilePublicP384, ProfilePublicRSA:
		return nil
	case ProfilePrivatePQC, ProfilePrivateCNSA2:
		return fmt.Errorf("profile %q needs an ML-DSA certificate from a private CA, which this build cannot order yet", profile)
	}
	return fmt.Errorf("profile %q is not known to this build", profile)
}

// GenerateCertKey creates a new private key for the profile.
func GenerateCertKey(profile string) (crypto.Signer, error) {
	if err := CheckProfile(profile); err != nil {
		return nil, err
	}
	switch profile {
	case ProfilePublicP384:
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case ProfilePublicRSA:
		return rsa.GenerateKey(rand.Reader, rsaCompatBits)
	}
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

// keyMatchesProfile checks a public key against the profile the grant names.
func keyMatchesProfile(pub crypto.PublicKey, profile string) error {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if profile == ProfilePublicDefault && k.Curve == elliptic.P256() || profile == ProfilePublicP384 && k.Curve == elliptic.P384() {
			return nil
		}
		return fmt.Errorf("the key is ECDSA %s, which is not what profile %q asks for", k.Curve.Params().Name, profile)
	case *rsa.PublicKey:
		if profile == ProfilePublicRSA && k.N.BitLen() == rsaCompatBits && k.E == 65537 {
			return nil
		}
		return fmt.Errorf("the key is RSA %d, which is not what profile %q asks for", k.N.BitLen(), profile)
	}
	return fmt.Errorf("the key type is not one profile %q allows", profile)
}

// MarshalKeyPEM encodes a private key as unencrypted PKCS #8. The caller writes it to a
// file only the service account can read.
func MarshalKeyPEM(key crypto.Signer) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// ParseKeyPEM reads a key written by MarshalKeyPEM.
func ParseKeyPEM(data []byte) (crypto.Signer, error) {
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("the file does not hold one PKCS #8 private key")
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	s, ok := k.(crypto.Signer)
	if !ok {
		return nil, errors.New("the key cannot sign")
	}
	return s, nil
}

// BuildCSR creates a signing request for exactly the names in the grant.
func BuildCSR(key crypto.Signer, g *Grant) ([]byte, error) {
	if err := keyMatchesProfile(key.Public(), g.CryptoProfile); err != nil {
		return nil, err
	}
	tmpl := &x509.CertificateRequest{DNSNames: append([]string(nil), g.Names...)}
	// A common name is optional and limited to 64 characters. It repeats the first name.
	if len(g.Names[0]) <= 64 {
		tmpl.Subject = pkix.Name{CommonName: g.Names[0]}
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil
}

var oidSubjectAltName = asn1.ObjectIdentifier{2, 5, 29, 17}

func sameNames(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	a := append([]string(nil), got...)
	b := append([]string(nil), want...)
	for i := range a {
		a[i] = strings.ToLower(a[i])
	}
	sort.Strings(a)
	sort.Strings(b)
	for i := range a {
		if a[i] != b[i] || i > 0 && a[i] == a[i-1] {
			return false
		}
	}
	return true
}

// CheckCSR is the runner's check before it orders. The request must be for exactly the
// grant's names, carry a key of the grant's profile, ask for nothing else, and be signed
// by its own key.
func CheckCSR(csrPEM string, g *Grant) (*x509.CertificateRequest, error) {
	block, rest := pem.Decode([]byte(csrPEM))
	if block == nil || block.Type != "CERTIFICATE REQUEST" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("the signing request is not one PEM certificate request")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("the signing request cannot be read: %v", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, errors.New("the signing request is not signed by its own key")
	}
	if err := CheckProfile(g.CryptoProfile); err != nil {
		return nil, err
	}
	if err := keyMatchesProfile(csr.PublicKey, g.CryptoProfile); err != nil {
		return nil, err
	}
	if len(csr.IPAddresses)+len(csr.EmailAddresses)+len(csr.URIs) != 0 {
		return nil, errors.New("the signing request asks for an address, email or URI, which a grant cannot allow")
	}
	if !sameNames(csr.DNSNames, g.Names) {
		return nil, fmt.Errorf("the signing request is for %s, but the grant allows exactly %s", strings.Join(csr.DNSNames, ", "), strings.Join(g.Names, ", "))
	}
	if cn := csr.Subject.CommonName; cn != "" && !strings.EqualFold(cn, g.Names[0]) {
		return nil, fmt.Errorf("the signing request has the common name %q, which is not the grant's first name", cn)
	}
	// Anything beyond the names (a CA flag, key usages, a policy) is not the grant's to give.
	for _, e := range csr.Extensions {
		if !e.Id.Equal(oidSubjectAltName) {
			return nil, fmt.Errorf("the signing request asks for an extension (%s) the grant does not cover", e.Id)
		}
	}
	return csr, nil
}

// IssuedCert is a chain that passed CheckIssued.
type IssuedCert struct {
	ChainPEM          string // leaf first, normalized
	Leaf              *x509.Certificate
	FingerprintSHA256 string // of the leaf, lowercase hex
}

func publicKeysEqual(a, b crypto.PublicKey) bool {
	type equaler interface{ Equal(crypto.PublicKey) bool }
	e, ok := a.(equaler)
	return ok && e.Equal(b)
}

// CheckIssued is the check on what a CA returned, used by the runner before it reports
// and by the helper before it installs. The first certificate must be for the given
// key, carry only names the grant allows, be an end-entity certificate, and be valid
// now. Every later certificate must be a CA certificate, and each must have signed the
// one before it.
func CheckIssued(chainPEM string, g *Grant, pub crypto.PublicKey, now time.Time) (*IssuedCert, error) {
	var certs []*x509.Certificate
	var out bytes.Buffer
	rest := []byte(chainPEM)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("the chain holds a %s, and only certificates belong in it", block.Type)
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("the chain holds a certificate that cannot be read: %v", err)
		}
		certs = append(certs, c)
		_ = pem.Encode(&out, &pem.Block{Type: "CERTIFICATE", Bytes: block.Bytes})
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("the chain holds something other than certificates")
	}
	if len(certs) == 0 || len(certs) > 8 {
		return nil, errors.New("the chain must hold 1 to 8 certificates")
	}
	leaf := certs[0]
	if leaf.IsCA {
		return nil, errors.New("the first certificate in the chain is a CA certificate, not the issued one")
	}
	if !publicKeysEqual(leaf.PublicKey, pub) {
		return nil, errors.New("the certificate is for a different key than the one in the signing request")
	}
	if now.Before(leaf.NotBefore.Add(-5*time.Minute)) || !now.Before(leaf.NotAfter) {
		return nil, fmt.Errorf("the certificate is not valid now (valid %s to %s)", leaf.NotBefore.UTC().Format(time.RFC3339), leaf.NotAfter.UTC().Format(time.RFC3339))
	}
	if len(leaf.IPAddresses)+len(leaf.EmailAddresses)+len(leaf.URIs) != 0 {
		return nil, errors.New("the certificate carries an address, email or URI, which the grant does not allow")
	}
	if len(leaf.DNSNames) == 0 {
		return nil, errors.New("the certificate carries no names")
	}
	allowed := map[string]bool{}
	for _, n := range g.Names {
		allowed[n] = true
	}
	for _, n := range leaf.DNSNames {
		if !allowed[strings.ToLower(n)] {
			return nil, fmt.Errorf("the certificate carries the name %q, which the grant does not allow", n)
		}
	}
	for i := 1; i < len(certs); i++ {
		if !certs[i].IsCA {
			return nil, fmt.Errorf("certificate %d in the chain is not a CA certificate", i+1)
		}
		if err := certs[i-1].CheckSignatureFrom(certs[i]); err != nil {
			return nil, fmt.Errorf("certificate %d in the chain did not sign the one before it", i+1)
		}
	}
	sum := sha256.Sum256(leaf.Raw)
	return &IssuedCert{ChainPEM: out.String(), Leaf: leaf, FingerprintSHA256: hex.EncodeToString(sum[:])}, nil
}
