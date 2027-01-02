package main

import (
	"crypto"
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/fips140"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"regexp"
	"strings"
	"testing"
	"time"
)

func mustDER(t *testing.T, v any) []byte {
	t.Helper()
	der, err := asn1.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func pemText(typ string, der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}))
}

func oidOf(t *testing.T, s string) asn1.ObjectIdentifier {
	t.Helper()
	oid, err := x509.ParseOID(s)
	if err != nil {
		t.Fatal(err)
	}
	var o asn1.ObjectIdentifier
	if _, err := asn1.Unmarshal(mustDER(t, asn1.RawValue{Tag: asn1.TagOID, Bytes: oidBytes(t, oid)}), &o); err != nil {
		t.Fatal(err)
	}
	return o
}

func oidBytes(t *testing.T, oid x509.OID) []byte {
	t.Helper()
	b, err := oid.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func pkcs8DER(t *testing.T, alg pkix.AlgorithmIdentifier, key []byte) []byte {
	return mustDER(t, struct {
		Version int
		Alg     pkix.AlgorithmIdentifier
		Key     []byte
	}{0, alg, key})
}

func spkiDER(t *testing.T, alg pkix.AlgorithmIdentifier, key []byte) []byte {
	return mustDER(t, struct {
		Alg pkix.AlgorithmIdentifier
		Key asn1.BitString
	}{alg, asn1.BitString{Bytes: key, BitLength: len(key) * 8}})
}

// certWithSPKI builds a certificate around any public key, signed with ECDSA. The
// signature is over the wrong bytes, which no classification step depends on.
func certWithSPKI(t *testing.T, spki []byte) []byte {
	t.Helper()
	type validity struct{ NotBefore, NotAfter time.Time }
	sigAlg := pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}}
	name := pkix.Name{CommonName: "fixture"}.ToRDNSequence()
	now := time.Now().UTC().Truncate(time.Second)
	sig, err := ecKey(t, elliptic.P256()).Sign(rand.Reader, make([]byte, 32), crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	tbs := struct {
		Version  int `asn1:"explicit,tag:0"`
		Serial   *big.Int
		SigAlg   pkix.AlgorithmIdentifier
		Issuer   pkix.RDNSequence
		Validity validity
		Subject  pkix.RDNSequence
		SPKI     asn1.RawValue
	}{2, big.NewInt(7), sigAlg, name, validity{now.Add(-time.Hour), now.AddDate(1, 0, 0)}, name, asn1.RawValue{FullBytes: spki}}
	return mustDER(t, struct {
		TBS asn1.RawValue
		Alg pkix.AlgorithmIdentifier
		Sig asn1.BitString
	}{asn1.RawValue{FullBytes: mustDER(t, tbs)}, sigAlg, asn1.BitString{Bytes: sig, BitLength: len(sig) * 8}})
}

func sshStr(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = binary.BigEndian.AppendUint32(out, uint32(len(p)))
		out = append(out, p...)
	}
	return out
}

// opensshPEM wraps a public blob in an openssh-key-v1 container. The private part is
// opaque filler, as it is to a scanner without the passphrase.
func opensshPEM(cipher string, pub []byte) string {
	b := append([]byte("openssh-key-v1\x00"), sshStr([]byte(cipher), []byte("none"), nil)...)
	b = binary.BigEndian.AppendUint32(b, 1)
	b = append(b, sshStr(pub, make([]byte, 900))...)
	return pemText("OPENSSH PRIVATE KEY", b)
}

// modulus returns an integer of exactly n bits as an SSH mpint. Sizes are read from the
// number, so tests do not need to generate slow 8192-bit keys.
func modulus(n int) *big.Int {
	return new(big.Int).Add(new(big.Int).Lsh(big.NewInt(1), uint(n-1)), big.NewInt(1))
}

func mpint(v *big.Int) []byte { return append([]byte{0}, v.Bytes()...) }

func sshRSA(n int) []byte { return sshStr([]byte("ssh-rsa"), []byte{1, 0, 1}, mpint(modulus(n))) }

type want struct {
	typ, algo string
	size      int
	risk      string
	vuln      bool
}

func checkFinding(t *testing.T, r AuditResult, w want) {
	t.Helper()
	if r.Type != w.typ || r.Algorithm != w.algo || r.KeySize != w.size || r.RiskLevel != w.risk || r.IsVulnerable != w.vuln {
		t.Errorf("got %s %q size=%d risk=%s vulnerable=%v, want %+v\n%s", r.Type, r.Algorithm, r.KeySize, r.RiskLevel, r.IsVulnerable, w, r.Description)
	}
	if !w.vuln && strings.Contains(strings.ToLower(r.Description), "quantum-vulnerable") {
		t.Errorf("safe finding described as vulnerable: %s", r.Description)
	}
}

func auditOne(t *testing.T, text string) AuditResult {
	t.Helper()
	r := AuditPEMBundle(text, "fixture", "/srv/fixture")
	if len(r) != 1 {
		t.Fatalf("got %d findings, want 1: %+v", len(r), r)
	}
	return r[0]
}

func TestAuditPEM_opensshPrivateKeys(t *testing.T) {
	ed := sshStr([]byte("ssh-ed25519"), make([]byte, 32))
	for name, c := range map[string]struct {
		blob []byte
		w    want
	}{
		"ed25519":  {ed, want{"private_key", "Ed25519", 256, "high", true}},
		"rsa1024":  {sshRSA(1024), want{"private_key", "RSA", 1024, "critical", true}},
		"rsa2048":  {sshRSA(2048), want{"private_key", "RSA", 2048, "high", true}},
		"rsa3072":  {sshRSA(3072), want{"private_key", "RSA", 3072, "high", true}},
		"rsa8192":  {sshRSA(8192), want{"private_key", "RSA", 8192, "high", true}},
		"ecdsa521": {sshStr([]byte("ecdsa-sha2-nistp521"), []byte("nistp521"), make([]byte, 133)), want{"private_key", "ECDSA", 521, "high", true}},
		"dsa":      {sshStr([]byte("ssh-dss"), mpint(modulus(1024)), nil, nil, nil), want{"private_key", "DSA", 1024, "critical", true}},
	} {
		for _, cipher := range []string{"none", "aes256-ctr"} {
			t.Run(name+"/"+cipher, func(t *testing.T) {
				r := auditOne(t, opensshPEM(cipher, c.blob))
				checkFinding(t, r, c.w)
				if got := strings.Contains(r.Description, "encrypted"); got != (cipher != "none") {
					t.Errorf("encrypted wording wrong: %s", r.Description)
				}
			})
		}
	}
	t.Run("truncated", func(t *testing.T) {
		r := auditOne(t, pemText("OPENSSH PRIVATE KEY", []byte("openssh-key-v1\x00\xff\xff\xff\xff")))
		checkFinding(t, r, want{"private_key", "Unknown", 0, "low", false})
	})
}

func TestAuditSSHKey_sizesFromBlob(t *testing.T) {
	for bits, risk := range map[int]string{1024: "critical", 2048: "high", 3072: "high", 4096: "high", 8192: "high"} {
		r := AuditSSHKey("ssh-rsa "+base64.StdEncoding.EncodeToString(sshRSA(bits))+" me@host", "id_rsa.pub", "")
		checkFinding(t, r, want{"ssh_key", "RSA", bits, risk, true})
	}
	r := AuditSSHKey("ssh-rsa AAAA!!!! me@host", "id_rsa.pub", "")
	checkFinding(t, r, want{"ssh_key", "RSA", 0, "high", true})
}

func TestAuditPEM_privateKeys(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ec := ecKey(t, elliptic.P384()).(*ecdsa.PrivateKey)
	sec1, err := x509.MarshalECPrivateKey(ec)
	if err != nil {
		t.Fatal(err)
	}
	var params dsa.Parameters
	params.P, params.Q, params.G = modulus(2048), modulus(256), big.NewInt(2)
	dsaAlg := pkix.AlgorithmIdentifier{Algorithm: oidOf(t, "1.2.840.10040.4.1"), Parameters: asn1.RawValue{FullBytes: mustDER(t, params)}}
	dsaTrad := mustDER(t, struct {
		Version       int
		P, Q, G, Y, X *big.Int
	}{0, params.P, params.Q, params.G, big.NewInt(3), big.NewInt(4)})
	k256 := pkix.AlgorithmIdentifier{Algorithm: oidOf(t, "1.2.840.10045.2.1"), Parameters: asn1.RawValue{FullBytes: mustDER(t, oidOf(t, "1.3.132.0.10"))}}
	pss := pkix.AlgorithmIdentifier{Algorithm: oidOf(t, "1.2.840.113549.1.1.10")}
	ed448 := pkix.AlgorithmIdentifier{Algorithm: oidOf(t, "1.3.101.113")}
	encPKCS8 := mustDER(t, struct {
		Alg  pkix.AlgorithmIdentifier
		Data []byte
	}{pkix.AlgorithmIdentifier{Algorithm: oidOf(t, "1.2.840.113549.1.5.13")}, make([]byte, 1232)})
	encTrad := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY",
		Headers: map[string]string{"Proc-Type": "4,ENCRYPTED", "DEK-Info": "AES-256-CBC,00"}, Bytes: make([]byte, 1200)}))

	for name, c := range map[string]struct {
		text string
		w    want
	}{
		"dsa pkcs8":       {pemText("PRIVATE KEY", pkcs8DER(t, dsaAlg, make([]byte, 34))), want{"private_key", "DSA", 2048, "high", true}},
		"dsa traditional": {pemText("DSA PRIVATE KEY", dsaTrad), want{"private_key", "DSA", 2048, "high", true}},
		"ed448":           {pemText("PRIVATE KEY", pkcs8DER(t, ed448, make([]byte, 59))), want{"private_key", "Ed448", 456, "high", true}},
		"secp256k1":       {pemText("PRIVATE KEY", pkcs8DER(t, k256, make([]byte, 109))), want{"private_key", "ECDSA", 256, "high", true}},
		"rsa-pss":         {pemText("PRIVATE KEY", pkcs8DER(t, pss, x509.MarshalPKCS1PrivateKey(rsaKey))), want{"private_key", "RSA", 2048, "high", true}},
		"encrypted pkcs8": {pemText("ENCRYPTED PRIVATE KEY", encPKCS8), want{"private_key", "Unknown (encrypted)", 0, "high", true}},
		"encrypted rsa":   {encTrad, want{"private_key", "RSA", 0, "high", true}},
		"ec with params":  {pemText("EC PARAMETERS", mustDER(t, oidOf(t, "1.3.132.0.34"))) + pemText("EC PRIVATE KEY", sec1), want{"private_key", "ECDSA", 384, "high", true}},
	} {
		t.Run(name, func(t *testing.T) {
			r := auditOne(t, c.text)
			checkFinding(t, r, c.w)
			if strings.HasPrefix(name, "encrypted") && !strings.Contains(r.Description, "size not determinable") {
				t.Errorf("size not disclosed as unknown: %s", r.Description)
			}
			if strings.HasPrefix(name, "encrypted") {
				assertPlan(t, r.Recommendation+strings.Join(r.RemediationSteps, ""), []string{"already protected by a passphrase"}, []string{"plaintext", "unencrypted"})
			}
			if d := strings.ToLower(r.Description); regexp.MustCompile(`(rsa|dsa|ec)[-0-9]* (rsa|dsa|ec) private key`).MatchString(d) {
				t.Errorf("algorithm named twice: %s", r.Description)
			}
		})
	}
}

func TestAuditPEMBundle_onlyParameters(t *testing.T) {
	if r := AuditPEMBundle(pemText("EC PARAMETERS", mustDER(t, oidOf(t, "1.3.132.0.34"))), "p.pem", ""); len(r) != 0 {
		t.Errorf("curve parameters hold no key: %+v", r)
	}
}

func TestAudit_postQuantumMaterial(t *testing.T) {
	names := map[string]string{
		"2.16.840.1.101.3.4.4.1": "ML-KEM-512", "2.16.840.1.101.3.4.4.2": "ML-KEM-768", "2.16.840.1.101.3.4.4.3": "ML-KEM-1024",
		"2.16.840.1.101.3.4.3.17": "ML-DSA-44", "2.16.840.1.101.3.4.3.18": "ML-DSA-65", "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
		"2.16.840.1.101.3.4.3.20": "SLH-DSA-SHA2-128s", "2.16.840.1.101.3.4.3.25": "SLH-DSA-SHA2-256f",
		"2.16.840.1.101.3.4.3.26": "SLH-DSA-SHAKE-128s", "2.16.840.1.101.3.4.3.31": "SLH-DSA-SHAKE-256f",
	}
	pubLen := map[string]int{"ML-DSA-44": 1312, "ML-DSA-65": 1952, "ML-DSA-87": 2592}
	for oid, name := range names {
		t.Run(name, func(t *testing.T) {
			alg := pkix.AlgorithmIdentifier{Algorithm: oidOf(t, oid)}
			n := pubLen[name] // Go checks the length of the types it knows
			if n == 0 {
				n = 800
			}
			spki := spkiDER(t, alg, make([]byte, n))
			der := certWithSPKI(t, spki)
			w := want{"certificate", name, 0, "secure", false}

			r := auditOne(t, pemText("CERTIFICATE", der))
			checkFinding(t, r, w)
			if !strings.Contains(r.Description, "signed with a classical algorithm") {
				t.Errorf("classical signature on a post-quantum key not mentioned: %s", r.Description)
			}
			if r.Certificate == nil || r.Certificate.PublicKeyAlgorithm != name {
				t.Errorf("inventory detail: %+v", r.Certificate)
			}
			cert, err := x509.ParseCertificate(der)
			if err != nil {
				t.Fatal(err)
			}
			checkFinding(t, AuditDERCertificate(cert, "c.der", ""), w)

			w.typ = "public_key"
			checkFinding(t, auditOne(t, pemText("PUBLIC KEY", spki)), w)
			w.typ = "private_key"
			r = auditOne(t, pemText("PRIVATE KEY", pkcs8DER(t, alg, make([]byte, 2400))))
			checkFinding(t, r, w)
			if strings.Contains(r.Recommendation, "replacement keypair") {
				t.Errorf("told to migrate a post-quantum key: %s", r.Recommendation)
			}
		})
	}
}

func TestAuditCertificate_derMatchesPEM(t *testing.T) {
	// Strict FIPS 140-3 mode refuses to make an RSA key under 2048 bits, so the weak-key
	// case runs in every other mode only.
	rsa1024, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil && !fips140.Enabled() {
		t.Fatal(err)
	}
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	for name, c := range map[string]struct {
		key     crypto.Signer
		derAlgo string
		w       want
	}{
		"p384":    {ecKey(t, elliptic.P384()), "ECDSA-384", want{"certificate", "ECDSA", 384, "high", true}},
		"ed25519": {ed, "Ed25519", want{"certificate", "Ed25519", 256, "high", true}},
		"rsa1024": {rsa1024, "RSA-1024", want{"certificate", "RSA", 1024, "critical", true}},
	} {
		t.Run(name, func(t *testing.T) {
			if name == "rsa1024" && err != nil {
				t.Skip("strict FIPS 140-3 mode:", err)
			}
			tc := makeCert(t, "x", c.key, nil, nil)
			checkFinding(t, auditOne(t, pemText("CERTIFICATE", tc.cert.Raw)), c.w)
			c.w.algo = c.derAlgo
			checkFinding(t, AuditDERCertificate(tc.cert, "x.cer", ""), c.w)
		})
	}
}

func TestAuditPEM_certificatesGoCannotParse(t *testing.T) {
	ed448 := spkiDER(t, pkix.AlgorithmIdentifier{Algorithm: oidOf(t, "1.3.101.113")}, make([]byte, 57))
	checkFinding(t, auditOne(t, pemText("CERTIFICATE", certWithSPKI(t, ed448))), want{"certificate", "Ed448", 456, "high", true})

	// crypto/x509 rejects the whole certificate for this curve.
	k256 := spkiDER(t, pkix.AlgorithmIdentifier{Algorithm: oidOf(t, "1.2.840.10045.2.1"),
		Parameters: asn1.RawValue{FullBytes: mustDER(t, oidOf(t, "1.3.132.0.10"))}}, make([]byte, 65))
	checkFinding(t, auditOne(t, pemText("CERTIFICATE", certWithSPKI(t, k256))), want{"certificate", "ECDSA", 256, "high", true})

	// "TRUSTED CERTIFICATE" is a certificate followed by OpenSSL trust settings.
	c := makeCert(t, "x", ecKey(t, elliptic.P256()), nil, nil)
	r := auditOne(t, pemText("TRUSTED CERTIFICATE", append(append([]byte{}, c.cert.Raw...), 0x30, 0)))
	checkFinding(t, r, want{"certificate", "ECDSA", 256, "high", true})
	if r.Certificate == nil {
		t.Error("no inventory detail")
	}
}

func TestAuditPEM_otherBlocks(t *testing.T) {
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "x"}}, ecKey(t, elliptic.P384()))
	if err != nil {
		t.Fatal(err)
	}
	w := want{"certificate_request", "ECDSA", 384, "high", true}
	checkFinding(t, auditOne(t, pemText("CERTIFICATE REQUEST", csr)), w)
	checkFinding(t, auditOne(t, pemText("NEW CERTIFICATE REQUEST", csr)), w)

	dh := mustDER(t, struct{ P, G *big.Int }{modulus(1024), big.NewInt(2)})
	checkFinding(t, auditOne(t, pemText("DH PARAMETERS", dh)), want{"algorithm", "DH", 1024, "critical", true})

	pgp := "-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nlQOY\n=abcd\n-----END PGP PRIVATE KEY BLOCK-----\n"
	checkFinding(t, auditOne(t, pgp), want{"keystore", "OpenPGP (RSA/ECC keys)", 0, "high", true})
}

func TestAuditPEM_garbageIsNotAConfidentFinding(t *testing.T) {
	for name, c := range map[string]struct{ text, typ string }{
		"bad base64":        {"-----BEGIN CERTIFICATE-----\nnot base64 !!!\n-----END CERTIFICATE-----\n", "certificate"},
		"small certificate": {pemText("CERTIFICATE", []byte("hello world")), "certificate"},
		"large certificate": {pemText("CERTIFICATE", make([]byte, 1000)), "certificate"},
		"private key":       {pemText("PRIVATE KEY", make([]byte, 1000)), "private_key"},
		"rsa private key":   {pemText("RSA PRIVATE KEY", make([]byte, 1000)), "private_key"},
		"encrypted key":     {pemText("ENCRYPTED PRIVATE KEY", make([]byte, 1000)), "private_key"},
		"request":           {pemText("CERTIFICATE REQUEST", make([]byte, 500)), "certificate_request"},
	} {
		t.Run(name, func(t *testing.T) {
			r := auditOne(t, c.text)
			checkFinding(t, r, want{c.typ, "Unknown", 0, "low", false})
			if r.Status != "Needs Review" {
				t.Errorf("status %q", r.Status)
			}
			out, err := GenerateCycloneDXCBOM([]AuditResult{r}, "h", "linux")
			if err != nil || !strings.Contains(string(out), `"nistQuantumSecurityLevel": 0`) {
				t.Errorf("unparsed file exported as quantum-safe: %s", out)
			}
		})
	}
}

func TestAuditCertificate_expiryNote(t *testing.T) {
	now := time.Now()
	day := 24 * time.Hour
	for name, c := range map[string]struct {
		from, to time.Time
		note     string
	}{
		"expired":       {now.Add(-60 * day), now.Add(-5 * day), "EXPIRED on " + now.Add(-5*day).UTC().Format("2006-01-02")},
		"3 days":        {now.Add(-day), now.Add(3*day - time.Hour), "expires soon, on " + now.Add(3*day-time.Hour).UTC().Format("2006-01-02")},
		"1 day":         {now.Add(-day), now.Add(time.Hour), "expires soon, on "},
		"not yet valid": {now.Add(5 * day), now.Add(400 * day), "not valid until " + now.Add(5*day).UTC().Format("2006-01-02")},
		"healthy":       {now.Add(-day), now.Add(200 * day), ""},
	} {
		t.Run(name, func(t *testing.T) {
			tc := makeCert(t, "x", ecKey(t, elliptic.P256()), nil, func(x *x509.Certificate) { x.NotBefore, x.NotAfter = c.from, c.to })
			for form, r := range map[string]AuditResult{
				"pem": auditOne(t, pemText("CERTIFICATE", tc.cert.Raw)),
				"der": AuditDERCertificate(tc.cert, "x.cer", ""),
			} {
				if c.note == "" && strings.Contains(r.Description, "NOTE:") || !strings.Contains(r.Description, c.note) {
					t.Errorf("%s: want %q in %s", form, c.note, r.Description)
				}
				if r.RiskLevel != "high" || r.Status != "Quantum Vulnerable" {
					t.Errorf("%s: expiry changed the quantum rating: %s %s", form, r.RiskLevel, r.Status)
				}
			}
			// The server reads the date up to the next full stop.
			d := AuditDERCertificate(tc.cert, "x.cer", "").Description
			date, _, _ := strings.Cut(strings.SplitN(d, "Expiry: ", 2)[1], ".")
			if date != tc.cert.NotAfter.Format("2006-01-02") {
				t.Errorf("expiry date reads as %q", date)
			}
		})
	}
}

func TestGenerateCycloneDXCBOM_emptyComponents(t *testing.T) {
	out, err := GenerateCycloneDXCBOM(nil, "h", "linux")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct{ Components json.RawMessage }
	if err := json.Unmarshal(out, &doc); err != nil || string(doc.Components) != "[]" {
		t.Errorf("components = %s, want []", doc.Components)
	}
}
