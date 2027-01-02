package main

// Structured certificate facts for the certificate inventory.
//
// Facts only: everything here is read from the certificate itself. Grading, expiry
// status and "is this a problem" are decided on the server, so they can change
// without an agent release.

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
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

// Algorithms whose identifier alone names them, including those Go does not parse into
// a typed key. The post-quantum identifiers also name the matching signatures.
var publicKeyOIDNames = map[string]string{
	"1.3.101.110": "X25519",
	"1.3.101.111": "X448",
	"1.3.101.112": "Ed25519",
	"1.3.101.113": "Ed448",
	// FIPS 203
	"2.16.840.1.101.3.4.4.1": "ML-KEM-512",
	"2.16.840.1.101.3.4.4.2": "ML-KEM-768",
	"2.16.840.1.101.3.4.4.3": "ML-KEM-1024",
	// FIPS 204
	"2.16.840.1.101.3.4.3.17": "ML-DSA-44",
	"2.16.840.1.101.3.4.3.18": "ML-DSA-65",
	"2.16.840.1.101.3.4.3.19": "ML-DSA-87",
	// FIPS 205
	"2.16.840.1.101.3.4.3.20": "SLH-DSA-SHA2-128s",
	"2.16.840.1.101.3.4.3.21": "SLH-DSA-SHA2-128f",
	"2.16.840.1.101.3.4.3.22": "SLH-DSA-SHA2-192s",
	"2.16.840.1.101.3.4.3.23": "SLH-DSA-SHA2-192f",
	"2.16.840.1.101.3.4.3.24": "SLH-DSA-SHA2-256s",
	"2.16.840.1.101.3.4.3.25": "SLH-DSA-SHA2-256f",
	"2.16.840.1.101.3.4.3.26": "SLH-DSA-SHAKE-128s",
	"2.16.840.1.101.3.4.3.27": "SLH-DSA-SHAKE-128f",
	"2.16.840.1.101.3.4.3.28": "SLH-DSA-SHAKE-192s",
	"2.16.840.1.101.3.4.3.29": "SLH-DSA-SHAKE-192f",
	"2.16.840.1.101.3.4.3.30": "SLH-DSA-SHAKE-256s",
	"2.16.840.1.101.3.4.3.31": "SLH-DSA-SHAKE-256f",
}

// Sizes of the fixed-size classical keys. Post-quantum sets carry their size in the name.
var fixedKeyBits = map[string]int{"X25519": 256, "X448": 448, "Ed25519": 256, "Ed448": 456}

// Curve sizes, including curves crypto/x509 refuses to parse.
var curveOIDBits = map[string]int{
	"1.2.840.10045.3.1.1":   192, // P-192
	"1.3.132.0.33":          224, // P-224
	"1.2.840.10045.3.1.7":   256, // P-256
	"1.3.132.0.34":          384, // P-384
	"1.3.132.0.35":          521, // P-521
	"1.3.132.0.10":          256, // secp256k1
	"1.3.36.3.3.2.8.1.1.7":  256, // brainpoolP256r1
	"1.3.36.3.3.2.8.1.1.11": 384, // brainpoolP384r1
	"1.3.36.3.3.2.8.1.1.13": 512, // brainpoolP512r1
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
	if algo, bits, ok := spkiFacts(cert.RawSubjectPublicKeyInfo); ok {
		return algo, bits
	}
	return "unknown", 0
}

// spkiFacts names the key in a SubjectPublicKeyInfo and gives its size, 0 if not known.
func spkiFacts(der []byte) (string, int, bool) {
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(der, &spki); err != nil {
		return "", 0, false
	}
	algo, bits := keyFacts(spki.Algorithm, spki.PublicKey.Bytes)
	return algo, bits, true
}

// pkcs8Facts is spkiFacts for a PKCS#8 private key.
func pkcs8Facts(der []byte) (string, int, bool) {
	var k struct {
		Version    int
		Algorithm  pkix.AlgorithmIdentifier
		PrivateKey []byte
	}
	if _, err := asn1.Unmarshal(der, &k); err != nil {
		return "", 0, false
	}
	algo, bits := keyFacts(k.Algorithm, k.PrivateKey)
	return algo, bits, true
}

// derPrivateKey recognises a private key stored as bare DER (PKCS#8, PKCS#1 RSA or SEC1
// EC) and returns it as the PEM block it would be. Returns nil for anything else.
func derPrivateKey(der []byte) *pem.Block {
	parses := func(v any) bool {
		rest, err := asn1.Unmarshal(der, v)
		return err == nil && len(rest) == 0
	}
	var pkcs8 struct {
		Version    int
		Algorithm  pkix.AlgorithmIdentifier
		PrivateKey []byte
	}
	var encrypted struct {
		Algorithm pkix.AlgorithmIdentifier
		Data      []byte
	}
	var pkcs1 struct {
		Version                   int
		N, E, D, P, Q, Dp, Dq, Qi *big.Int
	}
	var sec1 struct {
		Version    int
		PrivateKey []byte
		Curve      asn1.RawValue `asn1:"explicit,tag:0"`
	}
	switch {
	case parses(&pkcs8):
		return &pem.Block{Type: "PRIVATE KEY", Bytes: der}
	case parses(&encrypted) && strings.HasPrefix(encrypted.Algorithm.Algorithm.String(), "1.2.840.113549.1.5."): // PKCS#5
		return &pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: der}
	case parses(&pkcs1):
		return &pem.Block{Type: "RSA PRIVATE KEY", Bytes: der}
	case parses(&sec1) && sec1.Version == 1:
		return &pem.Block{Type: "EC PRIVATE KEY", Bytes: der}
	}
	return nil
}

func keyFacts(alg pkix.AlgorithmIdentifier, key []byte) (string, int) {
	oid := alg.Algorithm.String()
	switch oid {
	case "1.2.840.113549.1.1.1", "1.2.840.113549.1.1.10": // rsaEncryption, RSASSA-PSS
		return "RSA", modulusBits(key)
	case "1.2.840.10040.4.1":
		return "DSA", modulusBits(alg.Parameters.FullBytes)
	case "1.2.840.10045.2.1":
		return "ECDSA", namedCurveBits(alg.Parameters.FullBytes)
	}
	if n, ok := publicKeyOIDNames[oid]; ok {
		return n, fixedKeyBits[n]
	}
	return "OID " + oid, 0
}

func namedCurveBits(der []byte) int {
	var curve asn1.ObjectIdentifier
	if _, err := asn1.Unmarshal(der, &curve); err != nil {
		return 0 // explicit parameters
	}
	return curveOIDBits[curve.String()]
}

// modulusBits returns the size of the modulus in an RSA key or DSA/DH structure. It is
// the first integer, or the second when a version number comes first, and the larger.
func modulusBits(der []byte) int {
	var v struct{ A, B *big.Int }
	if _, err := asn1.Unmarshal(der, &v); err != nil {
		return 0
	}
	return max(v.A.BitLen(), v.B.BitLen())
}

// certificateSPKI finds the public key in a certificate crypto/x509 refuses to parse,
// such as one on a curve it does not implement.
func certificateSPKI(der []byte) []byte {
	var c struct {
		TBS struct {
			Version                           int `asn1:"optional,explicit,default:0,tag:0"`
			Serial                            *big.Int
			SigAlg                            pkix.AlgorithmIdentifier
			Issuer, Validity, Subject, PubKey asn1.RawValue
		}
	}
	if _, err := asn1.Unmarshal(der, &c); err != nil {
		return nil
	}
	return c.TBS.PubKey.FullBytes
}

// requestSPKI finds the public key in a PKCS#10 certificate request.
func requestSPKI(der []byte) []byte {
	var c struct {
		TBS struct {
			Version         int
			Subject, PubKey asn1.RawValue
		}
	}
	if _, err := asn1.Unmarshal(der, &c); err != nil {
		return nil
	}
	return c.TBS.PubKey.FullBytes
}

// sshString reads one length-prefixed field of the SSH wire format.
func sshString(b []byte) (field, rest []byte, ok bool) {
	if len(b) < 4 {
		return nil, nil, false
	}
	n := binary.BigEndian.Uint32(b)
	if uint64(n) > uint64(len(b)-4) {
		return nil, nil, false
	}
	return b[4 : 4+n], b[4+n:], true
}

// sshBlobFacts names the key in an SSH public key blob and gives its size.
func sshBlobFacts(blob []byte) (string, int, bool) {
	kind, rest, ok := sshString(blob)
	if !ok || len(kind) == 0 {
		return "", 0, false
	}
	switch t := strings.TrimPrefix(string(kind), "sk-"); {
	case t == "ssh-rsa":
		if _, rest, ok = sshString(rest); !ok { // public exponent
			return "", 0, false
		}
		n, _, ok := sshString(rest)
		return "RSA", new(big.Int).SetBytes(n).BitLen(), ok
	case t == "ssh-dss":
		p, _, ok := sshString(rest)
		return "DSA", new(big.Int).SetBytes(p).BitLen(), ok
	case strings.HasPrefix(t, "ecdsa-sha2-"):
		curve, _, ok := sshString(rest)
		return "ECDSA", map[string]int{"nistp256": 256, "nistp384": 384, "nistp521": 521}[string(curve)], ok
	case strings.HasPrefix(t, "ssh-ed25519"):
		return "Ed25519", fixedKeyBits["Ed25519"], true
	default:
		return string(kind), 0, true
	}
}

// opensshKeyFacts reads an openssh-key-v1 container. The public key in it is in clear
// even when the private key is protected by a passphrase.
func opensshKeyFacts(der []byte) (algo string, bits int, encrypted, ok bool) {
	b, found := bytes.CutPrefix(der, []byte("openssh-key-v1\x00"))
	if !found {
		return "", 0, false, false
	}
	var cipher []byte
	if cipher, b, ok = sshString(b); !ok {
		return "", 0, false, false
	}
	for range 2 { // KDF name and options
		if _, b, ok = sshString(b); !ok {
			return "", 0, false, false
		}
	}
	if len(b) < 4 { // number of keys
		return "", 0, false, false
	}
	blob, _, ok := sshString(b[4:])
	if !ok {
		return "", 0, false, false
	}
	algo, bits, ok = sshBlobFacts(blob)
	return algo, bits, string(cipher) != "none", ok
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
