package main

// Structured certificate facts for the certificate inventory.
//
// Facts only: everything here is read from the certificate itself. Grading, expiry
// status and "is this a problem" are decided on the server, so they can change
// without an agent release.

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"math/big"
	"path/filepath"
	"strings"
	"time"
)

// maxCertNames bounds the names sent for one certificate; SANCount keeps the real total.
const maxCertNames = 100

// CertDetail is one certificate at one location.
type CertDetail struct {
	SHA256             string   `json:"sha256"`
	Serial             string   `json:"serial"`
	SubjectCN          string   `json:"subjectCn,omitempty"`
	SubjectOrg         string   `json:"subjectOrg,omitempty"`
	IssuerCN           string   `json:"issuerCn,omitempty"`
	IssuerOrg          string   `json:"issuerOrg,omitempty"`
	DNSNames           []string `json:"dnsNames,omitempty"`
	IPAddresses        []string `json:"ipAddresses,omitempty"`
	SANCount           int      `json:"sanCount"`
	KeyUsage           []string `json:"keyUsage,omitempty"`
	ExtKeyUsage        []string `json:"extKeyUsage,omitempty"`
	SubjectKeyID       string   `json:"subjectKeyId,omitempty"`
	AuthorityKeyID     string   `json:"authorityKeyId,omitempty"`
	PublicKeyAlgorithm string   `json:"publicKeyAlgorithm"`
	PublicKeyBits      int      `json:"publicKeyBits,omitempty"`
	SPKISHA256         string   `json:"spkiSha256"`
	SignatureOID       string   `json:"signatureOid,omitempty"`
	SigningKeyBits     int      `json:"signingKeyBits,omitempty"` // measured from the signature; 0 = not known
	NotBefore          string   `json:"notBefore"`
	NotAfter           string   `json:"notAfter"`
	IsCA               bool     `json:"isCa"`
	PathLen            *int     `json:"pathLen,omitempty"`
	SelfSigned         bool     `json:"selfSigned"`
	PublicTLS          bool     `json:"publicTls"` // carries a CA/Browser Forum reserved policy
	Location           string   `json:"location,omitempty"`
	ManagedBy          string   `json:"managedBy,omitempty"`
}

var keyUsageNames = []struct {
	bit  x509.KeyUsage
	name string
}{
	{x509.KeyUsageDigitalSignature, "digitalSignature"},
	{x509.KeyUsageContentCommitment, "contentCommitment"},
	{x509.KeyUsageKeyEncipherment, "keyEncipherment"},
	{x509.KeyUsageDataEncipherment, "dataEncipherment"},
	{x509.KeyUsageKeyAgreement, "keyAgreement"},
	{x509.KeyUsageCertSign, "keyCertSign"},
	{x509.KeyUsageCRLSign, "cRLSign"},
}

var extKeyUsageNames = map[x509.ExtKeyUsage]string{
	x509.ExtKeyUsageAny:             "any",
	x509.ExtKeyUsageServerAuth:      "serverAuth",
	x509.ExtKeyUsageClientAuth:      "clientAuth",
	x509.ExtKeyUsageCodeSigning:     "codeSigning",
	x509.ExtKeyUsageEmailProtection: "emailProtection",
	x509.ExtKeyUsageTimeStamping:    "timeStamping",
	x509.ExtKeyUsageOCSPSigning:     "ocspSigning",
}

// Public keys Go does not parse into a typed key.
var publicKeyOIDNames = map[string]string{
	"2.16.840.1.101.3.4.3.17": "ML-DSA-44",
	"2.16.840.1.101.3.4.3.18": "ML-DSA-65",
	"2.16.840.1.101.3.4.3.19": "ML-DSA-87",
}

// newCertDetail reads one certificate. location is the file or store it came from.
func newCertDetail(cert *x509.Certificate, location string) *CertDetail {
	if cert == nil || len(cert.Raw) == 0 {
		return nil
	}
	fp := sha256.Sum256(cert.Raw)
	spki := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	d := &CertDetail{
		SHA256:         hex.EncodeToString(fp[:]),
		SubjectCN:      cert.Subject.CommonName,
		SubjectOrg:     firstOf(cert.Subject.Organization),
		IssuerCN:       cert.Issuer.CommonName,
		IssuerOrg:      firstOf(cert.Issuer.Organization),
		SANCount:       len(cert.DNSNames) + len(cert.IPAddresses) + len(cert.URIs) + len(cert.EmailAddresses),
		SubjectKeyID:   hex.EncodeToString(cert.SubjectKeyId),
		AuthorityKeyID: hex.EncodeToString(cert.AuthorityKeyId),
		SPKISHA256:     hex.EncodeToString(spki[:]),
		NotBefore:      cert.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:       cert.NotAfter.UTC().Format(time.RFC3339),
		IsCA:           certIsCA(cert),
		SelfSigned:     string(cert.RawSubject) == string(cert.RawIssuer) && cert.CheckSignatureFrom(cert) == nil,
		Location:       location,
		ManagedBy:      certManager(location),
	}
	if cert.SerialNumber != nil {
		d.Serial = cert.SerialNumber.Text(16)
	}
	// CheckSignatureFrom refuses a non-CA parent, which is the normal shape of a
	// self-signed server certificate, so check that case directly.
	if !d.SelfSigned && string(cert.RawSubject) == string(cert.RawIssuer) {
		d.SelfSigned = cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) == nil ||
			(len(cert.AuthorityKeyId) > 0 && string(cert.AuthorityKeyId) == string(cert.SubjectKeyId))
	}
	if cert.MaxPathLen > 0 || cert.MaxPathLenZero {
		n := cert.MaxPathLen
		d.PathLen = &n
	}
	for i, n := range cert.DNSNames {
		if i == maxCertNames {
			break
		}
		d.DNSNames = append(d.DNSNames, n)
	}
	for i, ip := range cert.IPAddresses {
		if i == maxCertNames {
			break
		}
		d.IPAddresses = append(d.IPAddresses, ip.String())
	}
	for _, u := range keyUsageNames {
		if cert.KeyUsage&u.bit != 0 {
			d.KeyUsage = append(d.KeyUsage, u.name)
		}
	}
	for _, u := range cert.ExtKeyUsage {
		if n, ok := extKeyUsageNames[u]; ok {
			d.ExtKeyUsage = append(d.ExtKeyUsage, n)
		}
	}
	for _, oid := range cert.UnknownExtKeyUsage {
		d.ExtKeyUsage = append(d.ExtKeyUsage, oid.String())
	}
	for _, oid := range cert.PolicyIdentifiers {
		s := oid.String()
		if s == "2.23.140.1.1" || strings.HasPrefix(s, "2.23.140.1.2.") {
			d.PublicTLS = true
		}
	}
	d.PublicKeyAlgorithm, d.PublicKeyBits = publicKeyFacts(cert)
	d.SignatureOID = signatureOID(cert.Raw)
	d.SigningKeyBits = signingKeyBits(d.SignatureOID, cert.Signature)
	return d
}

func firstOf(v []string) string {
	if len(v) > 0 {
		return v[0]
	}
	return ""
}

// certIsCA also recognises version 1 roots, which predate basic constraints.
func certIsCA(cert *x509.Certificate) bool {
	if cert.IsCA {
		return true
	}
	return cert.Version == 1 && string(cert.RawSubject) == string(cert.RawIssuer)
}

func publicKeyFacts(cert *x509.Certificate) (string, int) {
	switch k := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		return "RSA", k.N.BitLen()
	case *ecdsa.PublicKey:
		return "ECDSA", k.Params().BitSize
	case ed25519.PublicKey:
		return "Ed25519", 256
	}
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(cert.RawSubjectPublicKeyInfo, &spki); err != nil {
		return "unknown", 0
	}
	oid := spki.Algorithm.Algorithm.String()
	if n, ok := publicKeyOIDNames[oid]; ok {
		return n, 0
	}
	return "OID " + oid, 0
}

// signatureOID reads the algorithm from the DER, so algorithms Go cannot name are kept.
func signatureOID(der []byte) string {
	var c struct {
		TBS       asn1.RawValue
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}
	if _, err := asn1.Unmarshal(der, &c); err != nil {
		return ""
	}
	return c.Algorithm.Algorithm.String()
}

// signingKeyBits measures the ISSUER's key size from the signature it produced. The
// issuer certificate is usually not on the host, and without a size the server cannot
// grade the signature. An RSA signature is exactly as long as its modulus. ECDSA values
// r and s are below the curve order, so the longer one identifies the curve: the chance
// of both fitting a smaller curve is below 2^-60.
func signingKeyBits(oid string, sig []byte) int {
	switch {
	case strings.HasPrefix(oid, "1.2.840.113549.1.1."):
		return len(sig) * 8
	case strings.HasPrefix(oid, "1.2.840.10045.4."):
		var v struct{ R, S *big.Int }
		if _, err := asn1.Unmarshal(sig, &v); err != nil || v.R == nil || v.S == nil {
			return 0
		}
		n := v.R.BitLen()
		if s := v.S.BitLen(); s > n {
			n = s
		}
		for _, curve := range []int{192, 224, 256, 384, 521} {
			if n <= curve {
				return curve
			}
		}
	case oid == "1.3.101.112":
		return 256
	}
	return 0
}

// certManager names the tool that owns a certificate's folder, when the folder says so.
func certManager(location string) string {
	p := filepath.ToSlash(location)
	switch {
	case strings.Contains(p, "/etc/letsencrypt/"):
		return "certbot"
	case strings.Contains(p, "/.acme.sh/") || strings.Contains(p, "/etc/acme.sh/"):
		return "acme.sh"
	}
	return ""
}

// isPublicTrustStore reports whether a location holds the operating system's or a
// runtime's public CA list. Folders where an administrator adds private CAs are not
// included, because those are the organisation's own.
func isPublicTrustStore(location string) bool {
	p := strings.ToLower(strings.ReplaceAll(location, "\\", "/"))
	if strings.Contains(p, "/ca-trust/source/") || strings.Contains(p, "/usr/local/share/ca-certificates") {
		return false
	}
	base := p[strings.LastIndex(p, "/")+1:]
	if strings.Contains(base, "ca-bundle") || strings.Contains(base, "ca-certificates") || strings.HasPrefix(base, "cacert") {
		return true
	}
	for _, s := range []string{
		"/etc/ssl/certs/", "/etc/ssl/cert.pem", "/etc/pki/tls/certs/", "/etc/pki/tls/cert.pem",
		"/etc/pki/ca-trust/extracted/", "/usr/share/ca-certificates/", "/etc/ca-certificates/extracted/",
		"/ssl/certs/", "systemrootcertificates.keychain",
	} {
		if strings.Contains(p, s) {
			return true
		}
	}
	// Windows certificate provider paths, e.g. "...::CurrentUser\Root".
	return strings.HasSuffix(p, "/root") || strings.HasSuffix(p, "/authroot") || strings.HasSuffix(p, "/ca") && strings.Contains(p, "certificate::")
}

// inventoryDetail returns the details to report, or nil for a public CA in a trust
// store: those are not the organisation's certificates and stay folded on the server.
func inventoryDetail(cert *x509.Certificate, location string) *CertDetail {
	if cert == nil || (certIsCA(cert) && isPublicTrustStore(location)) {
		return nil
	}
	return newCertDetail(cert, location)
}
